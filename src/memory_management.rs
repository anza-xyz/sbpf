// Copyright 2022 Solana Maintainers <maintainers@solana.com>
//
// Licensed under the Apache License, Version 2.0 <http://www.apache.org/licenses/LICENSE-2.0> or
// the MIT license <http://opensource.org/licenses/MIT>, at your option. This file may not be
// copied, modified, or distributed except according to those terms.

#![cfg_attr(target_os = "windows", allow(dead_code))]

use rand::{thread_rng, Rng};
use std::marker::PhantomData;
use std::ops::Range;
use std::ptr::NonNull;
use std::sync::{Arc, LazyLock, Mutex};

#[cfg(not(any(target_os = "windows", target_family = "wasm")))]
extern crate libc;
#[cfg(not(any(target_os = "windows", target_family = "wasm")))]
use libc::c_void;

#[cfg(target_family = "wasm")]
use core::ffi::c_void;

#[cfg(target_os = "windows")]
use {
    core::ffi::c_void,
    windows_sys::Win32::{
        Foundation::GetLastError,
        System::{
            Memory::{
                VirtualAlloc, VirtualFree, VirtualProtect, MEM_COMMIT, MEM_RELEASE, MEM_RESERVE,
                PAGE_EXECUTE_READ, PAGE_PROTECTION_FLAGS, PAGE_READONLY, PAGE_READWRITE,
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
            let Some(raw) = NonNull::new(allocate_pages(len, hint)) else {
                continue;
            };
            let pages = Self {
                raw,
                len,
                origin: Origin::Anonymous,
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
        not(any(
            target_arch = "x86_64",
            all(test, not(any(target_os = "macos", target_family = "wasm")))
        )),
        expect(dead_code)
    )]
    pub(crate) fn sub2g(len: usize) -> Self {
        Self::whole(Pages::new_sub2g(len))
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

#[cfg(not(any(target_os = "windows", target_family = "wasm")))]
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

/// The size of a WebAssembly page, used as the page size on WebAssembly targets.
///
/// WebAssembly has no virtual memory API, so [`allocate_pages`] takes the pages from the global
/// allocator with this alignment instead of mapping them.
#[cfg(target_family = "wasm")]
const WASM_PAGE_SIZE: usize = 64 * 1024;

/// The layout of the allocation of `size_in_bytes` that backs pages on WebAssembly targets.
///
/// # Panics
///
/// Panics if `size_in_bytes` is zero (which `mmap` rejects as well) or too large.
#[cfg(target_family = "wasm")]
fn wasm_pages_layout(size_in_bytes: usize) -> std::alloc::Layout {
    match std::alloc::Layout::from_size_align(size_in_bytes, WASM_PAGE_SIZE) {
        Ok(layout) if layout.size() != 0 => layout,
        _ => panic!("cannot allocate {} bytes of pages", size_in_bytes),
    }
}

pub(crate) fn get_system_page_size() -> usize {
    #[cfg(target_family = "wasm")]
    {
        WASM_PAGE_SIZE
    }
    #[cfg(not(any(target_os = "windows", target_family = "wasm")))]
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
/// wherever the system prefers, or on Windows, null is returned instead. On WebAssembly, null is
/// returned for any non-null `hint`.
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
            target_family = "wasm" => if raw.is_null() {
                // WebAssembly has no virtual memory API: take zeroed, page-aligned memory from
                // the global allocator.
                let layout = wasm_pages_layout(size_in_bytes);
                // SAFETY: `wasm_pages_layout` never returns a zero-sized layout.
                raw = std::alloc::alloc_zeroed(layout).cast();
                if raw.is_null() {
                    std::alloc::handle_alloc_error(layout);
                }
            } else {
                // The global allocator cannot place memory at `hint`. Like on Windows, fail
                // rather than relocate.
                raw = std::ptr::null_mut();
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
    // `allocate_pages` allocated `raw` with this layout.
    #[cfg(target_family = "wasm")]
    std::alloc::dealloc(raw, wasm_pages_layout(size_in_bytes));
    #[cfg(not(any(target_os = "windows", target_family = "wasm")))]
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
    // WebAssembly has no page protection. Nothing is executed from these pages on WebAssembly,
    // and `Mapping<A>` still only hands out the accesses that `A` allows.
    #[cfg(target_family = "wasm")]
    let _ = (raw, size_in_bytes, permissions);
    #[cfg(not(any(target_os = "windows", target_family = "wasm")))]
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
    // there is nothing to map below 2 GiB. WebAssembly cannot place memory at a given address.
    #[cfg(not(any(target_os = "macos", target_family = "wasm")))]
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
