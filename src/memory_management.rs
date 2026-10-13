// Copyright 2022 Solana Maintainers <maintainers@solana.com>
//
// Licensed under the Apache License, Version 2.0 <http://www.apache.org/licenses/LICENSE-2.0> or
// the MIT license <http://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

#![cfg_attr(target_os = "windows", allow(dead_code))]

use rand::{thread_rng, Rng};
use std::fs::File;
use std::marker::PhantomData;
use std::ops::Range;
use std::ptr::NonNull;
use std::sync::{Arc, LazyLock, Mutex};

#[cfg(not(target_os = "windows"))]
extern crate libc;
#[cfg(not(target_os = "windows"))]
use libc::c_void;

#[cfg(target_os = "windows")]
use {
    core::ffi::c_void,
    windows_sys::Win32::{
        Foundation::{CloseHandle, GetLastError},
        System::{
            Memory::{
                CreateFileMappingW, MapViewOfFileEx, UnmapViewOfFile, VirtualAlloc, VirtualFree,
                VirtualProtect, FILE_MAP_COPY, FILE_MAP_EXECUTE, MEMORY_MAPPED_VIEW_ADDRESS,
                MEM_COMMIT, MEM_RELEASE, MEM_RESERVE, PAGE_EXECUTE_READ, PAGE_EXECUTE_WRITECOPY,
                PAGE_PROTECTION_FLAGS, PAGE_READONLY, PAGE_READWRITE,
            },
            SystemInformation::{GetSystemInfo, SYSTEM_INFO},
        },
    },
};

/// A free list for managing memory allocations of a fixed size.
struct FreeList {
    /// Pool of free blocks awaiting reuse.
    mem: Mutex<Vec<Pages>>,
    /// The size of each memory block.
    size: usize,
}

impl FreeList {
    /// Create a new free list with the specified size.
    ///
    /// This does not allocate any memory blocks; they are allocated lazily as needed.
    fn new(size: usize) -> Self {
        Self {
            mem: Mutex::new(Vec::new()),
            size,
        }
    }

    /// Allocate a memory block of the configured size.
    ///
    /// If a free block is available, it is reused; otherwise, a new block is allocated. [`Pages`]
    /// allocated through this method return to the pool when dropped.
    ///
    /// Returned memory has read-write permissions and may contain arbitrary
    /// bytes left over from a previous owner; the caller should not assume
    /// any particular contents.
    fn alloc(&self) -> Pages {
        let pages = { self.mem.lock().unwrap_or_else(|e| e.into_inner()).pop() };
        pages.unwrap_or_else(|| Pages::new(self.size, Origin::Pooled))
    }

    /// Add [`Pages`] to the list.
    ///
    /// The memory being inserted is expected to be read-write across the entire accessible range.
    fn free(&self, pages: Pages) {
        if pages.len != self.size {
            panic!("size mismatch: expected {}, got {}", self.size, pages.len);
        }

        self.mem
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(pages);
    }
}

impl Drop for FreeList {
    fn drop(&mut self) {
        for mut pages in self
            .mem
            .get_mut()
            .unwrap_or_else(|e| e.into_inner())
            .drain(..)
        {
            // `Pages::drop` would return pooled pages to the pool instead of unmapping them.
            pages.origin = Origin::Anonymous;
            drop(pages);
        }
    }
}

/// Minimum allocation size for a bucket.
const BUCKET_MIN: usize = 1024 * 128; // 128 KiB
/// Maximum allocation size for a bucket.
const BUCKET_MAX: usize = 1024 * 1024 * 256; // 256 MiB
/// Number of buckets in the free list.
const BUCKET_COUNT: usize =
    (BUCKET_MAX.trailing_zeros() - BUCKET_MIN.trailing_zeros()) as usize + 1;

const _: () = assert!(BUCKET_MIN.is_power_of_two());
const _: () = assert!(BUCKET_MAX.is_power_of_two());
const _: () = assert!(BUCKET_MIN <= BUCKET_MAX);
const _: () = assert!(BUCKET_MAX == BUCKET_MIN * (1 << (BUCKET_COUNT - 1)));

/// A free list that uses a bucketed strategy to manage memory
/// allocations of varying sizes.
///
/// Buckets are organized by power-of-two size, with the smallest
/// bucket being [`BUCKET_MIN`] and the largest being [`BUCKET_MAX`].
///
/// Allocations will be rounded up to the nearest power-of-two size
/// and stored in the corresponding bucket.
///
/// Returned blocks remain cached in the process-global pool and are not
/// released back to the OS during normal operation. This intentionally trades
/// higher retained RSS after peak load for fewer mmap/munmap calls during JIT
/// churn.
///
/// This is safe to use in a multi-threaded context -- locks are
/// sharded per bucket.
struct BucketedFreeList {
    buckets: [FreeList; BUCKET_COUNT],
}

impl BucketedFreeList {
    /// Construct an empty pool with one bucket per power-of-two size class.
    #[expect(clippy::arithmetic_side_effects)]
    fn new() -> Self {
        Self {
            buckets: core::array::from_fn(|i| FreeList::new(BUCKET_MIN * (1 << i))),
        }
    }

    /// Round up the requested size to the nearest power-of-two
    /// and determine the corresponding bucket index.
    #[inline]
    #[expect(clippy::arithmetic_side_effects)]
    fn bucket_idx(size: usize) -> usize {
        let bucket_bits = usize::BITS - (size.max(BUCKET_MIN) - 1).leading_zeros();
        bucket_bits as usize - const { BUCKET_MIN.trailing_zeros() as usize }
    }

    /// Allocate memory of at least the given size, which returns to the pool when dropped.
    fn alloc(&self, size: usize) -> Pages {
        self.buckets[Self::bucket_idx(size)].alloc()
    }

    /// Return the read-write `pages` to the pool.
    fn free(&self, pages: Pages) {
        self.buckets[Self::bucket_idx(pages.len)].free(pages)
    }
}

static ALLOCATOR: LazyLock<BucketedFreeList> = LazyLock::new(BucketedFreeList::new);

// FIXME: evaluate (re-)using a `Box<[u8]>` with a custom allocator (soon to be stabilized in
// 1.100.)
/// Pages of memory, which are unmapped (or returned to the `FreeList`) when dropped.
struct Pages {
    raw: NonNull<u8>,
    len: usize,
    origin: Origin,
}

// SAFETY: Proof by authority: `Pages` is roughly equivalent to a `Box<[u8]>`, which is `Send +
// Sync`.
unsafe impl Send for Pages {}
unsafe impl Sync for Pages {}

impl Pages {
    /// Map `len` bytes of zeroed, read-write pages.
    ///
    /// # Panics
    ///
    /// Panics if the pages cannot be mapped.
    fn new(len: usize, origin: Origin) -> Self {
        let raw = allocate_pages(len, std::ptr::null_mut());
        Self {
            raw: NonNull::new(raw).expect("mapped pages at a null address"),
            len,
            origin,
        }
    }

    /// Map `len` bytes of zeroed, read-write pages so that all addresses within the mapping fit
    /// within `i32::MAX`.
    ///
    /// # Panics
    ///
    /// Panics if no such pages could be mapped.
    fn new_sub2g(len: usize) -> Self {
        Self::map_sub2g_with(len, |at| {
            let raw = NonNull::new(allocate_pages(len, at))?;
            Some(Self {
                raw,
                len,
                origin: Origin::Anonymous,
            })
        })
    }

    /// Map `len` bytes with `map` at an address within the first 2 GiB, by trying it with hints.
    ///
    /// `map` is given the address hint, and returns the pages that it mapped, or `None` if the
    /// system refused to map them there.
    ///
    /// # Panics
    ///
    /// Panics if no such pages could be mapped.
    fn map_sub2g_with(len: usize, map: impl Fn(*mut c_void) -> Option<Self>) -> Self {
        const ALIGNMENT: usize = 64 * 1024;
        const LOWEST: usize = 256 * 1024 * 1024;
        const HIGHEST: usize = 2 * 1024 * 1024 * 1024;
        const ATTEMPTS: usize = 64;

        let slots = HIGHEST
            .saturating_sub(LOWEST)
            .checked_sub(len)
            .map(|spare| spare.saturating_div(ALIGNMENT).saturating_add(1));
        for _ in 0..slots.map_or(0, |_| ATTEMPTS) {
            let slot = thread_rng().gen_range(0..slots.unwrap_or(1));
            let hint = LOWEST.saturating_add(slot.saturating_mul(ALIGNMENT)) as *mut c_void;
            let Some(pages) = map(hint) else {
                continue;
            };
            // Without `MAP_FIXED` the address hint is only honored if the range is free. The
            // allocated pages might be elsewhere.
            if pages.raw.as_ptr() == hint.cast() {
                return pages;
            }
        }
        panic!("unable to map {} bytes below 2 GiB", len);
    }
}

impl Drop for Pages {
    fn drop(&mut self) {
        let raw = self.raw.as_ptr();
        if self.origin == Origin::Pooled {
            // SAFETY:
            //
            // Contract from `protect_pages`: These pages must an allocation that the caller owns.
            // Contract from `protect_pages`: While `permissions` apply, nothing may access these
            // pages in a way that `permissions` do not allow.
            //
            // Evidence: `Pages` encapsulates the mapping, and read-write allows any access.
            unsafe { protect_pages(raw, self.len, PagePermissions::ReadWrite) };
            return ALLOCATOR.free(Pages {
                raw: self.raw,
                len: self.len,
                origin: Origin::Pooled,
            });
        }
        // SAFETY:
        //
        // Contract from `free_pages`: `raw` and `size_in_bytes` must be a mapping that
        // [`allocate_pages`] created, which is not freed already.
        // Contract from `free_pages`: Nothing may access the allocation afterwards.
        //
        // Evidence: `Pages` encapsulates the mapping. Being inside `Drop` means the last use of
        // this type is over.
        //
        // Views of files on Windows are the exception: they are unmapped with `UnmapViewOfFile`,
        // and `munmap` on other systems handles them like any other mapping.
        #[cfg(target_os = "windows")]
        if self.origin == Origin::File {
            // SAFETY: Same evidence as above. `UnmapViewOfFile` takes the base address that
            // `MapViewOfFileEx` returned.
            unsafe {
                let view = MEMORY_MAPPED_VIEW_ADDRESS {
                    Value: raw.cast::<c_void>(),
                };
                winapi_error_guard!(UnmapViewOfFile, view);
            }
            return;
        }
        unsafe { free_pages(raw, self.len) };
    }
}

/// How [`Pages`] were materialized.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Origin {
    /// Anonymous memory.
    Anonymous,
    /// Memory from the pool [`ALLOCATOR`].
    Pooled,
    /// A view of a file.
    File,
}

/// Access permissions of [`Mapping`].
pub(crate) trait Access {
    const PERMISSIONS: PagePermissions;
}

/// Pages that can only be read.
pub(crate) enum Read {}
impl Access for Read {
    const PERMISSIONS: PagePermissions = PagePermissions::Read;
}

/// Pages that can be read and written.
pub(crate) enum ReadWrite {}
impl Access for ReadWrite {
    const PERMISSIONS: PagePermissions = PagePermissions::ReadWrite;
}

/// Pages that can be read and executed.
pub(crate) enum ReadExecute {}
impl Access for ReadExecute {
    const PERMISSIONS: PagePermissions = PagePermissions::ReadExecute;
}

/// Slices of data backed by mapped [`Pages`], with `A` describing valid ways to access the data.
///
/// This type is a smart reference counting pointer representing a portion of an underlying memory
/// allocation. A single mapping can be subdivided into mutually disjoint parts, each with their own
/// independent access permissions. The underlying alloction is released when every `Mapping` backed
/// by this storage is discarded.
///
/// Each `Mapping` guarantees that the alignment of data is at least a single page's worth. That
/// said, the alignment and size of a page can differ based on the target architecture.
pub(crate) struct Mapping<A = ReadWrite> {
    /// Releases the pages once all `Mapping`s are dropped.
    pages: Arc<Pages>,
    ptr: NonNull<u8>,
    len: usize,
    access: PhantomData<A>,
}

// SAFETY: Proof by authority: `Mapping` is roughly equivalent to a `Box<[u8]>`, which is `Send +
// Sync`.
unsafe impl<A> Send for Mapping<A> {}
unsafe impl<A> Sync for Mapping<A> {}

impl Mapping {
    /// Allocate at least `len` bytes of pages from the pool.
    ///
    /// The data in allocated pages is can be arbitrary.
    pub(crate) fn pooled(len: usize) -> Self {
        Self::whole(ALLOCATOR.alloc(len))
    }

    /// Map `len` bytes of zeroed pages that end below 2 GiB.
    ///
    /// # Panics
    ///
    /// Panics if no such pages could be mapped.
    #[cfg_attr(
        not(any(target_arch = "x86_64", all(test, not(target_os = "macos")))),
        expect(dead_code)
    )]
    pub(crate) fn sub2g(len: usize) -> Self {
        Self::whole(Pages::new_sub2g(len))
    }

    /// Map `len` bytes of `file`, from `offset` on, into read-write pages.
    ///
    /// # Panics
    ///
    /// Panics if the pages cannot be mapped.
    ///
    /// The offset must be a multiple of the page size, and on Windows of the allocation
    /// granularity, which is 64 KiB. The file must be open for reading, and on Windows for
    /// execution too.
    ///
    /// The mapping is private: the pages are copied when they are first written to, so what is
    /// written through the mapping does not reach the file. Debuggers can insert breakpoints into
    /// private mappings that are executable, but not into shared ones. These pages do not
    /// participate in the pool, as reusing them would overwrite the contents of the file.
    ///
    /// # Safety
    ///
    /// Until the mapping is dropped, the file must not be shortened below `offset` plus `len`,
    /// and the bytes there may only be overwritten with those that the mapping has at the same
    /// position, as pages that were not written to yet show what the file holds.
    #[cfg_attr(
        not(any(
            all(test, not(target_os = "windows")),
            all(feature = "runtime-dev", target_arch = "x86_64")
        )),
        expect(dead_code)
    )]
    pub(crate) unsafe fn file(file: &File, offset: u64, len: usize) -> Self {
        // SAFETY: forwarded to the caller.
        let pages = unsafe { Pages::from_file(file, offset, len, std::ptr::null_mut()) };
        Self::whole(pages.expect("mapped pages without a hint"))
    }

    /// Same as [`Mapping::file`], within the first 2 GiB of the address space, as [`sub2g`] is.
    ///
    /// # Panics
    ///
    /// Panics if no such pages could be mapped.
    ///
    /// # Safety
    ///
    /// See [`Mapping::file`].
    ///
    /// [`sub2g`]: Mapping::sub2g
    #[cfg_attr(
        not(any(
            all(test, not(any(windows, target_os = "macos"))),
            all(feature = "runtime-dev", target_arch = "x86_64")
        )),
        expect(dead_code)
    )]
    pub(crate) unsafe fn sub2g_file(file: &File, offset: u64, len: usize) -> Self {
        // SAFETY: forwarded to the caller.
        Self::whole(Pages::map_sub2g_with(len, |at| unsafe {
            Pages::from_file(file, offset, len, at)
        }))
    }

    /// All of the read-write `pages`.
    fn whole(pages: Pages) -> Self {
        Self {
            ptr: pages.raw,
            len: pages.len,
            pages: Arc::new(pages),
            access: PhantomData,
        }
    }

    /// Split into parts of byte-addressed ranges in `ranges`.
    ///
    /// Each range must start at a page boundary; conversely endpoint does not share this
    /// requirement.
    ///
    /// Each range must be mutually disjoint with all the other ranges.
    ///
    /// The bytes not addressed by `ranges` are no longer accessible through the successfully split
    /// `Mapping`s.
    ///
    /// If the mapping cannot be split into parts (whatever the reason,) the original mapping is
    /// returned.
    pub(crate) fn split<const N: usize>(
        mut self,
        ranges: [Range<usize>; N],
    ) -> Result<[Self; N], Self> {
        let page_size = get_system_page_size();
        for range in &ranges {
            if !range.start.is_multiple_of(page_size) {
                return Err(self);
            }
        }
        let Ok(parts) = self.get_disjoint_mut(ranges.clone()) else {
            return Err(self);
        };
        let parts = parts.map(|part| NonNull::from(part).cast::<u8>());
        Ok(std::array::from_fn(|i| Self {
            pages: Arc::clone(&self.pages),
            ptr: parts[i],
            len: ranges[i].len(),
            access: PhantomData,
        }))
    }
}

impl<A> Mapping<A> {
    /// Set the permissions of the pages that hold the bytes of `self` to `B`.
    ///
    /// # Panics
    ///
    /// Panics if the permissions cannot be changed.
    pub(crate) fn protect<B: Access>(self) -> Mapping<B> {
        if self.len != 0 {
            // SAFETY:
            //
            // Contract from `protect_pages`: These pages must be of an allocation that the caller
            // owns.
            // Contract from `protect_pages`: While `permissions` apply, nothing may access these
            // pages in a way that `permissions` do not allow.
            //
            // Evidence: `self` owns the pages that hold its bytes. No other part has bytes in
            // them, and `self` is consumed, so no references to them can remain. Afterwards, they
            // are only accessed through the mapping returned, whose type says these permissions,
            // until it is dropped. Dropping the last part makes all pages read-write before they
            // are reused.
            unsafe { protect_pages(self.ptr.as_ptr(), self.len, B::PERMISSIONS) };
            if matches!(B::PERMISSIONS, PagePermissions::ReadExecute) {
                // SAFETY:
                //
                // Contract from `invalidate_icache`: The bytes must be readable.
                //
                // Evidence: `self` owns the bytes, which have just been made readable.
                unsafe { invalidate_icache(self.ptr.as_ptr(), self.len) };
            }
        }
        Mapping {
            pages: self.pages,
            ptr: self.ptr,
            len: self.len,
            access: PhantomData,
        }
    }

    /// Shorten `self` to `len` bytes, if it is longer, which makes the rest inaccessible.
    pub(crate) fn truncate(&mut self, len: usize) {
        self.len = self.len.min(len);
    }

    /// The size of the whole mapping that `self` is a part of.
    pub(crate) fn mapped_len(&self) -> usize {
        self.pages.len
    }
}

macro_rules! impl_many {
    (impl $trait:path [$(for $ty:ty),*] $body:tt) => {
        $( impl $trait for $ty $body )*
    };
}

impl_many! {
impl std::ops::Deref [
    for Mapping<Read>,
    for Mapping<ReadWrite>,
    for Mapping<ReadExecute>
] {
    type Target = [u8];

    #[inline]
    fn deref(&self) -> &[u8] {
        // SAFETY:
        //
        // Contract from `slice::from_raw_parts`: `data` must be non-null, valid for reads for `len
        // * size_of::<T>()` many bytes, and it must be properly aligned. This means in particular:
        // The entire memory range of this slice must be contained within a single allocation!
        // Slices can never span across multiple allocations.
        //
        // Contract from `slice::from_raw_parts`: The total size `len * size_of::<T>()` of the
        // slice must be no larger than `isize::MAX`, and adding that size to `data` must not "wrap
        // around" the address space. See the safety documentation of `pointer::offset`.
        //
        // Evidence: `T` is `u8`, so the pointer is always aligned. The `len` bytes at `ptr` are
        // within the pages, which `pages` keeps mapped as long as `self` is live. Mapping is a
        // single object, which by definition must fit in an `isize` bytes.
        //
        // Contract from `slice::from_raw_parts`: The memory referenced by the returned slice must
        // not be mutated for the duration of lifetime `'a`, except inside an `UnsafeCell`.
        //
        // Evidence: Borrows `Mapping` for the duration of the slice borrow.
        //
        // Contract from `slice::from_raw_parts`: `data` must point to `len` consecutive properly
        // initialized values of type `T`.
        //
        // Evidence: u8 has no initialization invariants.
        unsafe { std::slice::from_raw_parts(self.ptr.as_ptr(), self.len) }
    }
}
}

impl std::ops::DerefMut for Mapping<ReadWrite> {
    #[inline]
    fn deref_mut(&mut self) -> &mut [u8] {
        // SAFETY: See `impl Deref for Self`.
        unsafe { std::slice::from_raw_parts_mut(self.ptr.as_ptr(), self.len) }
    }
}

#[cfg(not(target_os = "windows"))]
macro_rules! libc_error_guard {
    (succeeded?, mmap, $addr:expr, $($arg:expr),*) => {{
        *$addr = libc::mmap(*$addr, $($arg),*);
        *$addr != libc::MAP_FAILED
    }};
    (succeeded?, $function:ident, $($arg:expr),*) => {
        libc::$function($($arg),*) == 0
    };
    ($function:ident, $($arg:expr),* $(,)?) => {{
        const RETRY_COUNT: usize = 3;
        for i in 0..RETRY_COUNT {
            if libc_error_guard!(succeeded?, $function, $($arg),*) {
                break;
            } else if i.saturating_add(1) == RETRY_COUNT {
                let args = vec![$(format!("{:?}", $arg)),*];
                #[cfg(any(target_os = "freebsd", target_os = "ios", target_os = "macos"))]
                let errno = *libc::__error();
                #[cfg(any(target_os = "android", target_os = "netbsd", target_os = "openbsd"))]
                let errno = *libc::__errno();
                #[cfg(target_os = "linux")]
                let errno = *libc::__errno_location();
                panic!(
                    "Libc calling {} {:?} returned error code {}",
                    stringify!($function),
                    args,
                    errno
                );
            }
        }
    }};
}

#[cfg(target_os = "windows")]
macro_rules! winapi_error_guard {
    (succeeded?, VirtualAlloc, $addr:expr, $($arg:expr),*) => {{
        *$addr = VirtualAlloc(*$addr, $($arg),*);
        !(*$addr).is_null()
    }};
    (succeeded?, $function:ident, $($arg:expr),*) => {
        $function($($arg),*) != 0
    };
    ($function:ident, $($arg:expr),* $(,)?) => {{
        if !winapi_error_guard!(succeeded?, $function, $($arg),*) {
            let args = vec![$(format!("{:?}", $arg)),*];
            let errno = GetLastError();
            panic!(
                "WinAPI calling {} {:?} returned error code {}",
                stringify!($function),
                args,
                errno as i32,
            );
        }
    }};
}

impl Pages {
    /// Map `len` bytes of `file` from `offset` on as a private, copy-on-write view, requesting
    /// system to start the mapping at `at` as [`allocate_pages`] does.
    ///
    /// Returns `None` if `at` is not null and the system could not map the view there.
    ///
    /// # Safety
    ///
    /// See [`Mapping::file`].
    ///
    /// # Panics
    ///
    /// Panics if the pages cannot be mapped, unless `None` is returned.
    unsafe fn from_file(file: &File, offset: u64, len: usize, mut at: *mut c_void) -> Option<Self> {
        // SAFETY: the pages are new, nothing refers to them yet. The soundness requirements that
        // concern the contents of `file` are on the caller.
        cfg_select! {
            windows => unsafe {
                let handle = std::os::windows::io::AsRawHandle::as_raw_handle(file);
                let section = CreateFileMappingW(
                    handle,
                    std::ptr::null(),
                    PAGE_EXECUTE_WRITECOPY,
                    0,
                    0,
                    std::ptr::null(),
                );
                if section.is_null() {
                    panic!(
                        "WinAPI calling CreateFileMappingW returned error code {}",
                        GetLastError() as i32
                    );
                }
                // Copy-on-write views start out read-write, and can be made read-only or
                // executable.
                let view = MapViewOfFileEx(
                    section,
                    FILE_MAP_COPY | FILE_MAP_EXECUTE,
                    (offset >> 32) as u32,
                    offset as u32,
                    len,
                    at,
                );
                let errno = GetLastError();
                // The view keeps the section alive.
                CloseHandle(section);
                if view.Value.is_null() {
                    // Unlike `mmap`, `MapViewOfFileEx` fails rather than relocating if `at` is
                    // occupied.
                    if !at.is_null() {
                        return None;
                    }
                    panic!(
                        "WinAPI calling MapViewOfFileEx returned error code {}",
                        errno as i32
                    );
                }
                at = view.Value;
            }
            _ => unsafe {
                let offset = <libc::off_t as std::convert::TryFrom<u64>>::try_from(offset)
                    .expect("file offset out of range");
                libc_error_guard!(
                    mmap,
                    &mut at,
                    len,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_PRIVATE,
                    std::os::fd::AsRawFd::as_raw_fd(file),
                    offset,
                );
            }
        }
        Some(Self {
            raw: NonNull::new(at.cast::<u8>()).expect("mapped pages at a null address"),
            len,
            origin: Origin::File,
        })
    }
}

pub(crate) fn get_system_page_size() -> usize {
    #[cfg(not(target_os = "windows"))]
    unsafe {
        libc::sysconf(libc::_SC_PAGESIZE) as usize
    }
    #[cfg(target_os = "windows")]
    unsafe {
        let mut system_info: SYSTEM_INFO = std::mem::zeroed();
        GetSystemInfo(&mut system_info);
        system_info.dwPageSize as usize
    }
}

pub(crate) fn round_to_page_size(value: usize, page_size: usize) -> usize {
    value
        .saturating_add(page_size)
        .saturating_sub(1)
        .checked_div(page_size)
        .unwrap()
        .saturating_mul(page_size)
}

/// Map `size_in_bytes` of zeroed, read-write pages.
///
/// The mapping is placed at `hint` if it is non-null and the range is free. Otherwise it is placed
/// wherever the system prefers, or on Windows, null is returned instead.
///
/// # Panics
///
/// Panics if the underlying `mmap` / `madvise` / `VirtualAlloc` call fails.
fn allocate_pages(size_in_bytes: usize, hint: *mut c_void) -> *mut u8 {
    unsafe {
        let mut raw: *mut c_void = hint;
        cfg_select! {
            windows => if !hint.is_null() {
                // Unlike `mmap`, `VirtualAlloc` fails rather than relocating if `hint` is occupied.
                raw = VirtualAlloc(hint, size_in_bytes, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
            } else {
                winapi_error_guard!(
                    VirtualAlloc,
                    &mut raw,
                    size_in_bytes,
                    MEM_RESERVE | MEM_COMMIT,
                    PAGE_READWRITE,
                );
            }
            target_os = "linux" => {
                // SAFETY: mmap has no soundness invariants for the flags used here.
                libc_error_guard!(
                    mmap,
                    &mut raw,
                    size_in_bytes,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_ANONYMOUS | libc::MAP_SHARED,
                    -1,
                    0,
                );
                libc_error_guard!(madvise, raw, size_in_bytes, libc::MADV_DONTFORK);
            }
            _ => {
                // SAFETY: VirtualAlloc has no soundness invariants for the flags used here.
                libc_error_guard!(
                    mmap,
                    &mut raw,
                    size_in_bytes,
                    libc::PROT_READ | libc::PROT_WRITE,
                    libc::MAP_ANONYMOUS | libc::MAP_PRIVATE,
                    -1,
                    0,
                );
            }
        }
        raw.cast()
    }
}

/// Unmap the pages of an allocation.
///
/// # Safety
///
/// - `raw` and `size_in_bytes` must be a mapping that [`allocate_pages`] created, which is not
///   freed already.
/// - Nothing may access the allocation afterwards.
///
/// # Panics
///
/// Panics if the underlying `munmap` / `VirtualFree` call fails.
unsafe fn free_pages(raw: *mut u8, size_in_bytes: usize) {
    #[cfg(not(target_os = "windows"))]
    libc_error_guard!(munmap, raw.cast::<c_void>(), size_in_bytes);
    // MEM_RELEASE frees the whole reservation `raw` starts and requires a size of zero.
    #[cfg(target_os = "windows")]
    let _ = size_in_bytes;
    #[cfg(target_os = "windows")]
    winapi_error_guard!(VirtualFree, raw.cast::<c_void>(), 0, MEM_RELEASE);
}

#[derive(Copy, Clone)]
pub(crate) enum PagePermissions {
    Read,
    ReadWrite,
    ReadExecute,
}

/// Set the access `permissions` of the pages containing any part of the `size_in_bytes` bytes at
/// `raw`, which must be aligned to a page boundary.
///
/// # Safety
///
/// - Specified pages must be in a mapping that the caller owns.
/// - While `permissions` apply, nothing may access these pages in a way that `permissions` do not
///   allow.
///
/// # Panics
///
/// Panics if the underlying `mprotect` / `VirtualProtect` call fails.
unsafe fn protect_pages(raw: *mut u8, size_in_bytes: usize, permissions: PagePermissions) {
    #[cfg(not(target_os = "windows"))]
    {
        let prot = match permissions {
            PagePermissions::Read => libc::PROT_READ,
            PagePermissions::ReadWrite => libc::PROT_READ | libc::PROT_WRITE,
            PagePermissions::ReadExecute => libc::PROT_READ | libc::PROT_EXEC,
        };
        libc_error_guard!(mprotect, raw.cast::<c_void>(), size_in_bytes, prot);
    }
    #[cfg(target_os = "windows")]
    {
        let mut old: PAGE_PROTECTION_FLAGS = 0;
        let ptr_old: *mut PAGE_PROTECTION_FLAGS = &mut old;
        let prot = match permissions {
            PagePermissions::Read => PAGE_READONLY,
            PagePermissions::ReadWrite => PAGE_READWRITE,
            PagePermissions::ReadExecute => PAGE_EXECUTE_READ,
        };
        winapi_error_guard!(
            VirtualProtect,
            raw.cast::<c_void>(),
            size_in_bytes,
            prot,
            ptr_old,
        );
    }
}

/// Make instruction fetches observe what has been written to the `len` bytes at `ptr`.
///
/// # Safety
///
/// - The bytes must be readable.
unsafe fn invalidate_icache(ptr: *const u8, len: usize) {
    cfg_select! {
        not(target_arch = "aarch64") => {
            // The instruction fetches observe the stores without help.
            let _ = (ptr, len);
        }
        target_vendor = "apple" => {
            unsafe extern "C" {
                fn sys_icache_invalidate(start: *mut c_void, len: usize);
            }
            // SAFETY: Proof by authority: `sys_icache_invalidate` only requires the range to be
            // mapped, which the bytes being readable implies.
            unsafe { sys_icache_invalidate(ptr.cast_mut().cast(), len) }
        }
        any(target_os = "linux", target_os = "android") => {
            unsafe extern "C" {
                fn __clear_cache(begin: *mut libc::c_char, end: *mut libc::c_char);
            }
            let ptr = ptr.cast_mut().cast::<libc::c_char>();
            // SAFETY: Proof by authority: `__clear_cache` only requires the range to be mapped,
            // which the bytes being readable implies. `ptr + len` is one past the end of the
            // bytes.
            unsafe { __clear_cache(ptr, ptr.wrapping_add(len)) }
        }
        _ => {
            // The architectural minimum size of a cache line.
            const LINE: usize = 16;
            // SAFETY: Forwarded from the caller.
            unsafe { aarch64_invalidate_icache(ptr, len, LINE) }
        }
    }
}

/// [`invalidate_icache`] with the architectural cache maintenance instructions, by `line` bytes
/// at a time.
///
/// # Safety
///
/// - The bytes must be readable.
#[cfg(all(
    target_arch = "aarch64",
    not(any(target_vendor = "apple", target_os = "linux", target_os = "android"))
))]
unsafe fn aarch64_invalidate_icache(ptr: *const u8, len: usize, line: usize) {
    use std::arch::asm;
    let start = ptr as usize & !line.wrapping_sub(1);
    let end = (ptr as usize).wrapping_add(len);
    let mut address = start;
    while address < end {
        // SAFETY: Cleaning the cache line of readable memory does not change it.
        unsafe { asm!("dc cvau, {}", in(reg) address, options(nostack, preserves_flags)) };
        address = address.wrapping_add(line);
    }
    // SAFETY: Barriers have no effect on memory other than ordering accesses to it.
    unsafe { asm!("dsb ish", options(nostack, preserves_flags)) };
    let mut address = start;
    while address < end {
        // SAFETY: Invalidating the instruction cache line of readable memory does not change the
        // memory.
        unsafe { asm!("ic ivau, {}", in(reg) address, options(nostack, preserves_flags)) };
        address = address.wrapping_add(line);
    }
    // SAFETY: As above.
    unsafe { asm!("dsb ish", "isb", options(nostack, preserves_flags)) };
}

#[cfg(test)]
#[expect(clippy::single_range_in_vec_init)]
mod tests {
    use super::*;

    /// `len` bytes of zeroed pages, which are not pooled.
    fn new(len: usize) -> Mapping {
        Mapping::whole(Pages::new(len, Origin::Anonymous))
    }

    #[test]
    fn mapping_is_zeroed() {
        let mapping = new(get_system_page_size());
        assert!(mapping.iter().all(|&byte| byte == 0));
    }

    #[test]
    fn split_and_protect() {
        let page_size = get_system_page_size();
        let mapping = new(4 * page_size);
        let start = mapping.as_ptr();
        let Ok([mut a, b, mut c, empty]) = mapping.split([
            0..4,
            page_size..2 * page_size + 1,
            3 * page_size..4 * page_size,
            4 * page_size..4 * page_size,
        ]) else {
            unreachable!()
        };
        assert_eq!(a.len(), 4);
        assert_eq!(b.len(), page_size + 1);
        assert_eq!(c.as_ptr(), start.wrapping_add(3 * page_size));
        assert!(empty.is_empty());
        a.copy_from_slice(&[1, 2, 3, 4]);
        let a = a.protect::<Read>();
        let empty = empty.protect::<ReadExecute>();
        c.fill(5);
        drop(b);
        assert_eq!(*a, [1, 2, 3, 4]);
        let Ok([c0, c1]) = c.split([0..0, 0..2]) else {
            unreachable!()
        };
        let c1 = c1.protect::<ReadExecute>();
        let mut c1 = c1.protect::<ReadWrite>();
        c1[1] = 6;
        assert_eq!(*c1, [5, 6]);
        assert_eq!(a.mapped_len(), 4 * page_size);
        c1.truncate(1);
        assert_eq!(*c1, [5]);
        drop((a, c0, empty));
    }

    #[test]
    fn split_within_page() {
        assert!(new(get_system_page_size()).split([1..2]).is_err());
    }

    #[test]
    fn split_sharing_page() {
        let page_size = get_system_page_size();
        let ranges = [0..page_size + 1, page_size..2 * page_size];
        assert!(new(2 * page_size).split(ranges).is_err());
    }

    #[test]
    fn split_out_of_bounds() {
        let page_size = get_system_page_size();
        assert!(new(page_size).split([0..page_size + 1]).is_err());
    }

    #[test]
    fn split_reversed() {
        let page_size = get_system_page_size();
        assert!(new(2 * page_size).split([page_size..1]).is_err());
    }

    // macOS reserves the first 4 GiB of the address space of 64-bit processes (`__PAGEZERO`), so
    // there is nothing to map below 2 GiB.
    #[cfg(not(target_os = "macos"))]
    #[test]
    fn low_mapping() {
        let len = 2 * get_system_page_size();
        let mut mapping = Mapping::sub2g(len);
        let end = mapping.as_ptr_range().end as usize;
        assert!(end <= 1 << 31, "{:#x}", end);
        assert!(mapping.iter().all(|&byte| byte == 0));
        mapping.fill(0xcc);
        let mapping = mapping.protect::<ReadExecute>();
        assert!(mapping.iter().all(|&byte| byte == 0xcc));
    }

    /// A file of three pages, each filled with its number starting from 1.
    #[cfg(not(target_os = "windows"))]
    fn three_page_file() -> (std::fs::File, Vec<u8>) {
        use std::io::Write as _;
        let page_size = get_system_page_size();
        let path = std::env::temp_dir().join(format!(
            "sbpf-file-mapping-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        std::fs::remove_file(&path).unwrap();
        let contents: Vec<u8> = (0..page_size.saturating_mul(3))
            .map(|i| (i.checked_div(page_size).unwrap() as u8).saturating_add(1))
            .collect();
        file.write_all(&contents).unwrap();
        (file, contents)
    }

    /// Writes to the mapping of the file are visible through it, but do not reach the file.
    #[cfg(not(target_os = "windows"))]
    fn check_file_mapping(mut file: std::fs::File, contents: Vec<u8>, mut mapping: Mapping) {
        use std::io::{Read as _, Seek as _};
        let page_size = get_system_page_size();
        assert_eq!(&mapping[..], &contents[page_size..]);
        mapping.fill(0xcc);
        let mapping = mapping.protect::<ReadExecute>();
        assert!(mapping.iter().all(|&byte| byte == 0xcc));
        drop(mapping);
        let mut read = Vec::new();
        file.rewind().unwrap();
        file.read_to_end(&mut read).unwrap();
        assert_eq!(read, contents);
    }

    /// A file mapping shows the contents of the file, and writes to it do not reach the file.
    #[cfg(not(target_os = "windows"))]
    #[test]
    fn file_mapping() {
        let page_size = get_system_page_size();
        let (file, contents) = three_page_file();
        // SAFETY: the file is not changed while it is mapped.
        let mapping = unsafe { Mapping::file(&file, page_size as u64, 2 * page_size) };
        check_file_mapping(file, contents, mapping);
    }

    /// Same as `file_mapping`, within the first 2 GiB.
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    #[test]
    fn sub2g_file_mapping() {
        let page_size = get_system_page_size();
        let (file, contents) = three_page_file();
        // SAFETY: the file is not changed while it is mapped.
        let mapping = unsafe { Mapping::sub2g_file(&file, page_size as u64, 2 * page_size) };
        let end = mapping.as_ptr_range().end as usize;
        assert!(end <= 1 << 31, "{:#x}", end);
        check_file_mapping(file, contents, mapping);
    }

    /// Pooled pages come back read-write from the pool, whatever they were made before.
    #[test]
    fn pooled_mapping_returns_writable() {
        for _ in 0..4 {
            let mut mapping = Mapping::pooled(BUCKET_MIN);
            assert_eq!(mapping.len(), BUCKET_MIN);
            mapping.fill(0xcc);
            let Ok([head, tail]) = mapping.split([0..1, BUCKET_MIN / 2..BUCKET_MIN]) else {
                unreachable!()
            };
            let head = head.protect::<Read>();
            let tail = tail.protect::<ReadExecute>();
            assert_eq!(tail[BUCKET_MIN / 2 - 1], 0xcc);
            drop(tail);
            assert_eq!(*head, [0xcc]);
        }
    }
}
