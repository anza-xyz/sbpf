//! This module defines memory regions

use crate::{
    aligned_memory::Pod,
    ebpf,
    error::{EbpfError, ProgramResult, StableResult},
    program::SBPFVersion,
    vm::{Config, ContextObject, EbpfVm, EncryptedHostAddressToEbpfVm},
};
use alloc::{
    alloc::{alloc, handle_alloc_error, Layout},
    boxed::Box,
    vec,
    vec::Vec,
};
use core::fmt::Formatter;
use core::{array, cell::UnsafeCell, fmt, mem, ops::Range, ptr};

/// Types that can be used as backing memory for memory mappings.
///
/// ## Safety
///
/// The implementers must ensure that the returned address and byte length are contained by the
/// implementing type's objects.
pub unsafe trait HostMemoryObject {
    /// The provenance-exposed address in the host address space for this object.
    ///
    /// Normally this is just an address of the pointer.
    fn host(self) -> HostBuffer;
}

/// Types that can be directly mapped into VM memory space should implement this trait.
///
/// The blanket implementations of [`HostMemoryObject`] for `*const T` where `T: VmExposable` allow
/// exposing the implementing types to the guests directly.
pub trait VmExposable {}

/// Types that can be directly and mutably mapped into VM memory space.
///
/// The blanket implementations of [`HostMemoryObject`] for `*mut T` where `T: VmExposableMut` allow
/// mutably exposing the implementing types to the guests directly.
///
/// ## Safety
///
/// The type must not have any invariants that could be broken by the guest's modifications to the
/// data within objects of this type.
pub unsafe trait VmExposableMut {}

unsafe impl VmExposableMut for u8 {}
impl<T: VmExposableMut> VmExposable for T {}

unsafe impl<T: VmExposable> HostMemoryObject for *const T {
    fn host(self) -> HostBuffer {
        HostBuffer::Immutable(ptr::slice_from_raw_parts(
            self.cast(),
            core::mem::size_of::<T>(),
        ))
    }
}

unsafe impl<T: VmExposableMut> HostMemoryObject for *mut T {
    fn host(self) -> HostBuffer {
        HostBuffer::Mutable(ptr::slice_from_raw_parts_mut(
            self.cast(),
            core::mem::size_of::<T>(),
        ))
    }
}

unsafe impl<T: VmExposable> HostMemoryObject for *const [T] {
    fn host(self) -> HostBuffer {
        HostBuffer::Immutable(ptr::slice_from_raw_parts(
            self.cast(),
            self.len().checked_mul(core::mem::size_of::<T>()).unwrap(),
        ))
    }
}

unsafe impl<T: VmExposableMut> HostMemoryObject for *mut [T] {
    fn host(self) -> HostBuffer {
        HostBuffer::Mutable(ptr::slice_from_raw_parts_mut(
            self.cast(),
            self.len().checked_mul(core::mem::size_of::<T>()).unwrap(),
        ))
    }
}

unsafe impl<T: VmExposable, const N: usize> HostMemoryObject for *const [T; N] {
    fn host(self) -> HostBuffer {
        HostBuffer::Immutable(ptr::slice_from_raw_parts(
            self.cast(),
            N.checked_mul(core::mem::size_of::<T>()).unwrap(),
        ))
    }
}

unsafe impl<T: VmExposableMut, const N: usize> HostMemoryObject for *mut [T; N] {
    fn host(self) -> HostBuffer {
        HostBuffer::Mutable(ptr::slice_from_raw_parts_mut(
            self.cast(),
            N.checked_mul(core::mem::size_of::<T>()).unwrap(),
        ))
    }
}

/// Either mutable or immutable slice, returned by [`MemoryRegion::host_buffer`].
#[derive(PartialEq, Eq, Copy, Clone, Debug)]
#[repr(u64)]
pub enum HostBuffer {
    /// The `MemoryRegion` is read-only.
    Immutable(*const [u8]),
    /// The `MemoryRegion` is mutable (`AccessType::Store` is permitted.)
    Mutable(*mut [u8]),
}

impl HostBuffer {
    /// The length of this host buffer.
    pub fn len(&self) -> usize {
        match self {
            HostBuffer::Immutable(p) => p.len(),
            HostBuffer::Mutable(p) => p.len(),
        }
    }

    /// `true` if this host buffer has a length of 0.
    pub fn is_empty(&self) -> bool {
        match self {
            HostBuffer::Immutable(p) => p.is_empty(),
            HostBuffer::Mutable(p) => p.is_empty(),
        }
    }

    /// `true` if this is a `HostBuffer::Mutable`.
    pub fn is_mutable(&self) -> bool {
        matches!(self, HostBuffer::Mutable(_))
    }

    /// Make this host buffer mutable.
    ///
    /// # Safety
    ///
    /// This host buffer *must* have been initially constructed with a mutable pointer.
    pub unsafe fn mutable(self) -> Self {
        match self {
            HostBuffer::Immutable(p) => HostBuffer::Mutable(p.cast_mut()),
            HostBuffer::Mutable(_) => self,
        }
    }

    /// Make this host buffer immutable.
    pub fn immutable(self) -> Self {
        match self {
            HostBuffer::Immutable(_) => self,
            HostBuffer::Mutable(p) => Self::Immutable(p.cast_const()),
        }
    }

    /// Subslice this host buffer with the provided range.
    #[inline]
    pub fn get(self, range: core::ops::Range<usize>) -> Option<Self> {
        if range.end > self.len() {
            return None;
        }
        let new_len = range.end.checked_sub(range.start)?;
        unsafe {
            // SAFETY:
            //
            // Contract from `ptr::add`: If the computed offset is non-zero, then self
            // must be derived from a pointer to some allocation, and the entire memory
            // range between self and the result must be in bounds of that allocation.
            // In particular, this range must not "wrap around" the edge of the address
            // space.
            //
            // Evidence: We take care to ensure to only get here if the `begin_offset`
            // (and a stronger condition: `begin_offset + len`) would be within `len()`
            // of the base pointer.
            //
            // Contract from `ptr::add`: The offset in bytes, count * size_of::<T>(),
            // computed on mathematical integers (without "wrapping around"), must fit
            // in an isize.
            //
            // Evidence: Allocation size in Rust, including those of the region backing
            // memory here specifically, may not exceed `isize::MAX` bytes.
            Some(match self {
                HostBuffer::Immutable(p) => HostBuffer::Immutable(ptr::slice_from_raw_parts(
                    p.byte_add(range.start).cast(),
                    new_len,
                )),
                HostBuffer::Mutable(p) => HostBuffer::Mutable(ptr::slice_from_raw_parts_mut(
                    p.byte_add(range.start).cast(),
                    new_len,
                )),
            })
        }
    }

    /// Pointer to a slice of the host memory.
    #[inline(always)]
    pub fn ptr(self) -> *const [u8] {
        match self {
            HostBuffer::Immutable(p) => p,
            HostBuffer::Mutable(p) => p,
        }
    }

    /// Mutble pointer to a slice of the host memory.
    #[inline(always)]
    pub fn ptr_mut(self) -> *mut [u8] {
        match self {
            HostBuffer::Immutable(p) => {
                debug_assert!(false, "ptr_mut, but buffer is immutable");
                p.cast_mut()
            }
            HostBuffer::Mutable(p) => p,
        }
    }
}

unsafe impl HostMemoryObject for HostBuffer {
    fn host(self) -> HostBuffer {
        self
    }
}

/// Memory region for bounds checking and address translation
#[derive(Eq, PartialEq, Clone)]
#[repr(C)]
pub struct MemoryRegion {
    /// The start of the host buffer, see [`Self::host_buffer`].
    pub(crate) host_addr: *mut u8,
    /// The length of the host buffer.
    pub(crate) len: u64,
    /// Same as `len` if the region is mutable, and 0 otherwise.
    ///
    /// This allows a single-comparison check for the codegen of a store instruction.
    pub(crate) mutable_len: u64,
    /// start virtual address
    pub(crate) vm_addr: u64,
    /// User defined payload for [`ContextObject::handle_access_violation`]
    pub access_violation_handler_payload: Option<u16>,
}

impl MemoryRegion {
    /// Create a VM memory region with host `address` pointing to a `len` bytes of data.
    ///
    /// This region will be made available in the guest at `vm_addr`.
    fn new_internal(host: HostBuffer, vm_addr: u64) -> Self {
        let mut region = MemoryRegion {
            host_addr: ptr::null_mut(),
            len: 0,
            mutable_len: 0,
            vm_addr,
            access_violation_handler_payload: None,
        };
        region.set_host_buffer(host);
        region
    }

    /// Set the fields that describe the host memory, see [`Self::host_buffer`].
    fn set_host_buffer(&mut self, host: HostBuffer) {
        let len = host.len() as u64;
        self.host_addr = host.ptr().cast::<u8>().cast_mut();
        self.len = len;
        self.mutable_len = if host.is_mutable() { len } else { 0 };
    }

    /// Creates a new, empty `MemoryRegion`.
    ///
    /// This does not require to provide any backing host memory.
    pub fn new_empty(vm_addr: u64) -> Self {
        const EMPTY: &[u8] = &[];
        Self::new_internal((&raw const *EMPTY).host(), vm_addr)
    }

    /// Creates a new `MemoryRegion` backed by the provided host memory.
    ///
    /// The backing memory must remain allocated for the duration of the returned `MemoryRegion`.
    pub fn new<HO: HostMemoryObject>(host: HO, vm_addr: u64) -> Self {
        Self::new_internal(host.host(), vm_addr)
    }

    /// Redirect this memory region to a different location in host memory.
    ///
    /// Depending on whether `HO` is mutable, the writability of the region is adjusted as well.
    ///
    /// # Safety
    ///
    /// If this `MemoryRegion` is a part of a [`MemoryMapping`] then, after redirection, this region
    /// must adhere to all the same contracts as the `MemoryRegion`s used for
    /// [`MemoryMapping::replace_region`].
    pub unsafe fn redirect<HO: HostMemoryObject>(&mut self, host: HO) {
        self.set_host_buffer(host.host());
    }

    /// Ensure that this memory region is immutable.
    pub fn make_immutable(&mut self) {
        unsafe {
            // SAFETY:
            // Contract from `MemoryRegion::redirect`: memory region must be live for
            // the duration of the mapping.
            //
            // Evidence: Since we aren't changing where the host buffer is pointing at,
            // the condition must already have been satisfied at the time this function was called
            // and thus remains satisfied.
            //
            // Contract from `MemoryRegion::redirect`: For `MemoryRegions` marked mutable...
            //
            // Evidence: Memory region is no longer mutable.
            self.redirect(self.host_buffer().immutable());
        }
    }

    /// Returns the vm address space covered by this MemoryRegion
    pub fn vm_addr_range(&self) -> Range<u64> {
        self.vm_addr..self.vm_addr.saturating_add(self.len() as u64)
    }

    /// Whether stores to the region are allowed.
    fn is_mutable(&self) -> bool {
        debug_assert!(self.mutable_len == self.len || self.mutable_len == 0);
        self.mutable_len != 0
    }

    /// Return the raw slice to the host memory that this memory region points at.
    ///
    /// This can be used to construct a new memory region.
    pub fn host_buffer(&self) -> HostBuffer {
        let host = ptr::slice_from_raw_parts_mut(self.host_addr, self.len as usize);
        if self.is_mutable() {
            HostBuffer::Mutable(host)
        } else {
            HostBuffer::Immutable(host.cast_const())
        }
    }

    /// Length of this memory region in bytes.
    pub fn len(&self) -> usize {
        self.len as usize
    }

    /// Is the length of this memory region 0 bytes?
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Convert a virtual machine address into a host slice.
    ///
    /// The returned slice will have exactly `len` bytes. If the provided `vm_addr` does not
    /// correlate to a valid subslice of this region for `access_type`, a `None` will be returned.
    /// Stores are within `mutable_len`, which is 0 if the region is not mutable.
    #[inline]
    pub(crate) fn vm_to_host_buffer(
        &self,
        access_type: AccessType,
        vm_addr: u64,
        len: u32,
    ) -> Option<HostBuffer> {
        let bound = match access_type {
            AccessType::Load => self.len,
            AccessType::Store => self.mutable_len,
        };
        debug_assert!(bound <= self.len);
        // This can happen if a region starts at an offset from the base region
        // address, as `AlignedMemoryMapping::find_region` selects a region by
        // the upper bits of `vm_addr` alone.
        if vm_addr < self.vm_addr {
            return None;
        }

        let begin_offset = vm_addr.saturating_sub(self.vm_addr);
        // On 64-bit hosts, the byte bound also proves that adding one cannot overflow.
        if cfg!(target_pointer_width = "64") && len == 1 {
            return if begin_offset < bound {
                self.host_buffer()
                    .get(begin_offset as usize..begin_offset.saturating_add(1) as usize)
            } else {
                None
            };
        }
        match begin_offset.checked_add(u64::from(len)) {
            Some(end_offset) if end_offset <= bound => self
                .host_buffer()
                .get(begin_offset as usize..end_offset as usize),
            _ => None,
        }
    }

    /// The aligned region slot for the last mapped address of this region.
    fn aligned_region_slot_for_last_address(&self, virtual_address_bits: u32) -> u64 {
        let vm_addr = self
            .vm_addr
            .saturating_add((self.len() as u64).saturating_sub(1));
        vm_addr.wrapping_shr(virtual_address_bits)
    }
}

impl fmt::Debug for MemoryRegion {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let vm_addr = self.vm_addr_range();
        let (host_addr, len) = (self.host_addr.addr() as u64, self.len);
        let mutable = self.is_mutable();
        write!(
            f,
            "host_addr: {:#x?}-{:#x?}, vm_addr: {:#x?}-{:#x?}, len: {}, mutable: {}, payload {:?}",
            host_addr,
            host_addr.saturating_add(len),
            vm_addr.start,
            vm_addr.end,
            len,
            mutable,
            self.access_violation_handler_payload,
        )
    }
}

impl core::cmp::PartialOrd for MemoryRegion {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl core::cmp::Ord for MemoryRegion {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        self.vm_addr.cmp(&other.vm_addr)
    }
}

/// Type of memory access
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum AccessType {
    /// Read
    Load,
    /// Write
    Store,
}

impl core::fmt::Display for AccessType {
    fn fmt(&self, f: &mut core::fmt::Formatter) -> core::fmt::Result {
        f.write_str(match self {
            Self::Load => "reading",
            Self::Store => "writing",
        })
    }
}

/// The supporting information for [`MemoryMapping`].
pub(crate) struct MappingHeader {
    initialized: bool,
    /// Executable sbpf_version
    sbpf_version: SBPFVersion,
    max_call_depth: i64,
    stack_frame_size: i64,
    /// The length of [`MemoryMapping::regions`].
    #[cfg_attr(not(all(feature = "std", target_arch = "x86_64")), expect(dead_code))]
    pub(crate) regions_len: usize,
    /// The number of aligned regions, and the index of the first unaligned region (if any).
    aligned_regions: usize,

    /// Cache of the recent lookups.
    cache: UnsafeCell<MappingCache>,
    /// Converts the Eytzinger order back to `regions` indices.
    region_index_lookup: Box<[usize]>,
    /// The unaligned regions' `vm_addr` fields in Eytzinger order.
    region_addresses: Box<[u64]>,

    /// The guest address past the last aligned slot.
    ///
    /// To be used to check whether a vm_addr falls into the aligned or unaligned case.
    pub(crate) aligned_addr_end: u64,
    /// log2 of `Config::aligned_region_size`, the size of the slots of the aligned regions
    pub(crate) virtual_address_bits: u32,
}

impl MappingHeader {
    pub(crate) const LAYOUT: Layout =
        match Layout::new::<MappingHeader>().align_to(mem::align_of::<MemoryRegion>()) {
            Ok(layout) => layout.pad_to_align(),
            Err(_) => panic!("MemoryMapping header is too large"),
        };

    /// The size of the slots of the aligned regions, `Config::aligned_region_size`.
    #[inline(always)]
    fn slot_size(&self) -> u64 {
        let bits = self.virtual_address_bits;
        // SAFETY: `bits` is the `trailing_zeros` of a non-zero `usize`.
        unsafe { core::hint::assert_unchecked(bits < u64::BITS) };
        1u64.wrapping_shl(bits)
    }
}

/// Maps virtual memory to host memory.
///
/// The regions of a mapping are sorted by their guest address and split into two parts:
///
/// * the aligned regions: the longest prefix of the regions in which region `i` starts at the
///   beginning of slot `i` and ends within it (slot being `1 << virtual_address_bits` bytes of
///   guest addresses starting at `i << virtual_address_bits`). These are found directly by the slot
///   of an address; and
/// * the unaligned regions: the rest, of any size and at any guest address after the last aligned
///   region, including the rest of its slot.
///
/// The number of regions is fixed when the mapping is created. A mapping is constructed by
/// allocating it with [`Self::new`], setting its regions with [`Self::get_regions_mut`], and
/// checking them with [`Self::initialize`].
#[repr(C)]
pub struct MemoryMapping {
    pub(crate) header: MappingHeader,
    regions: [MemoryRegion],
}

impl fmt::Debug for MemoryMapping {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryMapping")
            .field("max_call_depth", &self.header.max_call_depth)
            .field("stack_frame_size", &self.header.stack_frame_size)
            .field("sbpf_version", &self.header.sbpf_version)
            .field("aligned_regions", &self.header.aligned_regions)
            .field("regions", &&self.regions)
            .field("cache", &self.header.cache)
            .finish()
    }
}

impl MemoryMapping {
    /// Creates an initialized mapping of `len` empty regions.
    ///
    /// Each region is placed at the start of their corresponding aligned slot.
    pub fn new(len: usize, config: &Config, sbpf_version: SBPFVersion) -> Box<Self> {
        debug_assert!(config.aligned_region_size.is_power_of_two());
        let virtual_address_bits = config.aligned_region_size.trailing_zeros();
        let layout = Layout::array::<MemoryRegion>(len)
            .and_then(|regions| MappingHeader::LAYOUT.extend(regions))
            .expect("too many memory regions")
            .0
            .pad_to_align();
        // SAFETY: `layout` is not zero-sized, it includes the `MappingHeader`.
        let data = unsafe { alloc(layout) };
        if data.is_null() {
            handle_alloc_error(layout);
        }
        // Unintuitively, the length of the slice is the number of the regions.
        let mapping = ptr::slice_from_raw_parts_mut(data, len) as *mut Self;
        unsafe {
            let first_region = (&raw mut (*mapping).regions).cast::<MemoryRegion>();
            for index in 0..len {
                first_region.add(index).write(MemoryRegion::new_empty(
                    (index as u64).wrapping_shl(virtual_address_bits),
                ));
            }
            (&raw mut (*mapping).header).write(MappingHeader {
                initialized: true,
                sbpf_version,
                max_call_depth: config.max_call_depth as i64,
                stack_frame_size: config.stack_frame_size as i64,
                regions_len: len,
                aligned_regions: 0,
                cache: UnsafeCell::new(MappingCache::new()),
                region_index_lookup: Box::default(),
                region_addresses: Box::default(),
                aligned_addr_end: 0,
                virtual_address_bits,
            });
            // SAFETY: `mapping` points to an allocation with the layout of a `MemoryMapping`
            // with `len` regions, which is initialized field by field before `Box::from_raw`.
            let mut mapping = Box::from_raw(mapping);
            mapping.recompute_aligned_split(len);
            mapping
        }
    }

    /// Creates a mapping of `regions`.
    ///
    /// This is a convenience wrapper over [`Self::new`], with the regions set to `regions`.
    /// The produced `MemoryMapping` is `initialized` and can be used right away.
    ///
    /// # Safety
    ///
    /// Refer to [`Self::get_regions_mut`].
    pub unsafe fn from_regions(
        regions: Vec<MemoryRegion>,
        config: &Config,
        sbpf_version: SBPFVersion,
    ) -> Result<Box<Self>, EbpfError> {
        let mut mapping = Self::new(regions.len(), config, sbpf_version);
        // SAFETY: contract delegated to caller.
        unsafe { mapping.get_regions_mut().clone_from_slice(&regions) }
        mapping.initialize()?;
        Ok(mapping)
    }

    /// Map virtual memory to host memory.
    #[inline(always)]
    pub fn map(
        &self,
        access_type: AccessType,
        vm_addr: u64,
        len: u32,
    ) -> StableResult<HostBuffer, EbpfError> {
        if let Some((_, region)) = self.find_aligned_region(vm_addr) {
            if let Some(buffer) = self.map_aligned_region(region, access_type, vm_addr, len) {
                return StableResult::Ok(buffer);
            }
        }
        // The aligned regions are the common case.
        core::hint::cold_path();
        if let Some((_, region)) = self.find_unaligned_region(vm_addr) {
            if let Some(buffer) = Self::map_unaligned_region(region, access_type, vm_addr, len) {
                return StableResult::Ok(buffer);
            }
        }
        StableResult::Err(self.generate_access_violation(access_type, vm_addr, u64::from(len)))
    }

    /// The host buffer for an access to the aligned `region`, if it is allowed.
    #[inline(always)]
    fn map_aligned_region(
        &self,
        region: &MemoryRegion,
        access_type: AccessType,
        vm_addr: u64,
        len: u32,
    ) -> Option<HostBuffer> {
        let host = self.host_ptr_aligned_region(region, access_type, vm_addr, len)?;
        let buffer = ptr::slice_from_raw_parts_mut(host, len as usize);
        Some(match region.host_buffer() {
            HostBuffer::Immutable(_) => HostBuffer::Immutable(buffer),
            HostBuffer::Mutable(_) => HostBuffer::Mutable(buffer),
        })
    }

    /// The host address for an access of `len` bytes at `vm_addr` to the aligned `region`.
    ///
    /// Produces `Some` only when the access is valid.
    #[inline(always)]
    fn host_ptr_aligned_region(
        &self,
        region: &MemoryRegion,
        access_type: AccessType,
        vm_addr: u64,
        len: u32,
    ) -> Option<*mut u8> {
        let bound = match access_type {
            AccessType::Load => region.len,
            AccessType::Store => region.mutable_len,
        };
        let slot_mask = self.header.slot_size().wrapping_sub(1);
        debug_assert_eq!(region.vm_addr, vm_addr & !slot_mask);
        let offset = vm_addr & slot_mask;
        if offset.wrapping_add(u64::from(len)) > bound {
            return None;
        }
        // SAFETY: `offset + len` is within the host buffer.
        Some(unsafe { region.host_addr.add(offset as usize) })
    }

    /// The host buffer for an access to the unaligned `region`, if it is allowed.
    #[inline(always)]
    fn map_unaligned_region(
        region: &MemoryRegion,
        access_type: AccessType,
        vm_addr: u64,
        len: u32,
    ) -> Option<HostBuffer> {
        region.vm_to_host_buffer(access_type, vm_addr, len)
    }

    /// Loads `size_of::<T>()` bytes at the given guest address without invoking the
    /// access violation handler.
    ///
    /// Returns `None` if the access is not allowed. [`Self::load_second_attempt`] may still succeed
    /// and will return an appropriate error for the guest.
    #[inline]
    pub fn load_first_attempt<T: Pod + Into<u64>>(&mut self, vm_addr: u64) -> Option<u64> {
        let len = mem::size_of::<T>() as u32;
        debug_assert!(len <= mem::size_of::<u64>() as u32);
        if let Some((_, region)) = self.find_aligned_region(vm_addr) {
            if let Some(host) = self.host_ptr_aligned_region(region, AccessType::Load, vm_addr, len)
            {
                return Some(unsafe { ptr::read_unaligned::<T>(host.cast()) }.into());
            }
        }
        // The aligned regions are the common case.
        core::hint::cold_path();
        self.load_unaligned::<T>(vm_addr)
    }

    /// [`Self::load_first_attempt`] for the unaligned regions.
    ///
    /// Out of line, so that the aligned case does not need to preserve registers for it.
    #[inline(never)]
    fn load_unaligned<T: Pod + Into<u64>>(&self, vm_addr: u64) -> Option<u64> {
        let len = mem::size_of::<T>() as u32;
        let buf = self.map_unaligned(AccessType::Load, vm_addr, len)?;
        Some(unsafe { ptr::read_unaligned::<T>(buf.ptr().cast()) }.into())
    }

    /// Stores `value` at the given guest address without invoking the access violation handler.
    ///
    /// Returns `true` if store succeeded. [`Self::store_second_attempt`] may still succeed even if
    /// `false` is returned.
    #[inline]
    pub fn store_first_attempt<T: Pod>(&mut self, value: T, vm_addr: u64) -> bool {
        let len = mem::size_of::<T>() as u32;
        debug_assert!(len <= mem::size_of::<u64>() as u32);
        if let Some((_, region)) = self.find_aligned_region(vm_addr) {
            if let Some(host) =
                self.host_ptr_aligned_region(region, AccessType::Store, vm_addr, len)
            {
                unsafe { ptr::write_unaligned::<T>(host.cast(), value) };
                return true;
            }
        }
        // The aligned regions are the common case.
        core::hint::cold_path();
        self.store_unaligned(value, vm_addr)
    }

    /// [`Self::store_first_attempt`] for the unaligned regions.
    ///
    /// Out of line, so that the aligned case does not need to preserve registers for it.
    #[inline(never)]
    fn store_unaligned<T: Pod>(&self, value: T, vm_addr: u64) -> bool {
        let len = mem::size_of::<T>() as u32;
        let Some(buf) = self.map_unaligned(AccessType::Store, vm_addr, len) else {
            return false;
        };
        unsafe { ptr::write_unaligned::<T>(buf.ptr_mut().cast(), value) };
        true
    }

    /// The host buffer for an access of `len` bytes at `vm_addr` within the unaligned regions, if
    /// it is allowed.
    ///
    /// Does not consider the aligned regions, see [`Self::find_region`] for how the two relate.
    #[inline(always)]
    pub(crate) fn map_unaligned(
        &self,
        access_type: AccessType,
        vm_addr: u64,
        len: u32,
    ) -> Option<HostBuffer> {
        let (_index, region) = self.find_unaligned_region(vm_addr)?;
        Self::map_unaligned_region(region, access_type, vm_addr, len)
    }

    /// Invokes [`ContextObject::handle_access_violation`], then loads `size_of::<T>()`
    /// bytes at the given guest address.
    #[cold]
    #[inline(never)]
    pub fn load_second_attempt<T: Pod + Into<u64>, C: ContextObject>(
        vm_addr: u64,
        mut vm: EncryptedHostAddressToEbpfVm<C>,
    ) {
        unsafe {
            // SAFETY: Sound under the stacked lifetimes model – we've only one `VmAddress`.
            vm.with_vm(|vm| {
                let len = mem::size_of::<T>() as u32;
                debug_assert!(len <= mem::size_of::<u64>() as u32);
                if let Some(buf) = Self::map_second_attempt(AccessType::Load, vm_addr, len, vm) {
                    let value = ptr::read_unaligned::<T>(buf.ptr().cast());
                    vm.program_result = ProgramResult::Ok(value.into());
                }
            })
        }
    }

    /// Invokes [`ContextObject::handle_access_violation`], then stores `value` at the given
    /// guest address.
    #[cold]
    #[inline(never)]
    pub fn store_second_attempt<T: Pod, C: ContextObject>(
        value: T,
        vm_addr: u64,
        mut vm: EncryptedHostAddressToEbpfVm<C>,
    ) {
        unsafe {
            // SAFETY: Sound under the stacked lifetimes model – we've only one `VmAddress`.
            vm.with_vm(|vm| {
                let len = mem::size_of::<T>() as u32;
                debug_assert!(len <= mem::size_of::<u64>() as u32);
                if let Some(buf) = Self::map_second_attempt(AccessType::Store, vm_addr, len, vm) {
                    ptr::write_unaligned::<T>(buf.ptr_mut().cast(), value);
                    vm.program_result = ProgramResult::Ok(0);
                }
            })
        }
    }

    /// Invokes [`ContextObject::handle_access_violation`], then maps `len` bytes at the given
    /// guest address.
    ///
    /// Returns `None` if the access is not allowed, with the error in `vm.program_result`.
    ///
    /// Must be called within [`EncryptedHostAddressToEbpfVm::with_vm`], which accounts for the
    /// budget that the handler may consume.
    #[inline]
    pub(crate) fn map_second_attempt<C: ContextObject>(
        access_type: AccessType,
        vm_addr: u64,
        len: u32,
        vm: &mut EbpfVm<C>,
    ) -> Option<HostBuffer> {
        debug_assert!(vm.memory().header.initialized);
        match invoke_access_violation_handler_then_map(vm.context(), access_type, vm_addr, len) {
            StableResult::Ok(buf) => Some(buf),
            StableResult::Err(e) => {
                vm.program_result = ProgramResult::Err(e);
                None
            }
        }
    }

    /// Returns the `MemoryRegion` which may contain the given address.
    #[inline(always)]
    pub fn find_region(&self, vm_addr: u64) -> Option<(usize, &MemoryRegion)> {
        let aligned = self.find_aligned_region(vm_addr);
        if let Some((_, region)) = aligned {
            if region.vm_addr_range().contains(&vm_addr) {
                return aligned;
            }
        }
        // The aligned regions are the common case.
        core::hint::cold_path();
        // The unaligned regions may follow the last aligned region in its slot.
        self.find_unaligned_region(vm_addr).or(aligned)
    }

    /// Returns the aligned `MemoryRegion` of the slot of the given address, or `None` if the
    /// address is past the aligned regions.
    #[inline(always)]
    fn find_aligned_region(&self, vm_addr: u64) -> Option<(usize, &MemoryRegion)> {
        let header = &self.header;
        debug_assert!(header.initialized);
        if vm_addr < header.aligned_addr_end {
            let slot = vm_addr.wrapping_shr(header.virtual_address_bits) as usize;
            // SAFETY: `slot < aligned_regions <= regions.len()`, as `vm_addr < aligned_addr_end`.
            return Some((slot, unsafe { self.regions.get_unchecked(slot) }));
        }
        None
    }

    /// Returns the unaligned `MemoryRegion` which may contain the given address.
    #[allow(clippy::arithmetic_side_effects)]
    #[inline(always)]
    fn find_unaligned_region(&self, vm_addr: u64) -> Option<(usize, &MemoryRegion)> {
        let header = &self.header;
        if header.region_addresses.is_empty() {
            return None;
        }
        // SAFETY:
        // &mut references to the mapping cache are only created internally from methods that do not
        // invoke each other. MemoryMapping is !Sync, so the cache reference below is guaranteed to
        // be unique.
        let cache = unsafe { &mut *header.cache.get() };
        if let Some(index) = cache.find(vm_addr) {
            // SAFETY:
            // Cached index, we validated it before caching it. See the corresponding safety section
            // in the miss branch.
            Some((index, unsafe { self.regions.get_unchecked(index) }))
        } else {
            let mut index = 1;
            while index <= header.region_addresses.len() {
                // SAFETY:
                // we start the search at index=1 and in the loop condition check
                // for index <= len, so bound checks can be avoided
                index = (index << 1)
                    + unsafe { *header.region_addresses.get_unchecked(index - 1) <= vm_addr }
                        as usize;
            }
            index >>= index.trailing_zeros() + 1;
            if index == 0 {
                return None;
            }
            // SAFETY:
            // we check for index==0 above, and by construction if we get here index
            // must be contained in region
            index = unsafe { *header.region_index_lookup.get_unchecked(index - 1) };
            let region = unsafe { self.regions.get_unchecked(index) };
            cache.insert(region.vm_addr_range(), index);
            Some((index, region))
        }
    }

    /// Returns the `MemoryRegion`s in this mapping.
    #[inline(always)]
    pub fn get_regions(&self) -> &[MemoryRegion] {
        &self.regions
    }

    /// Returns the [`MemoryRegion`]s as mutable.
    ///
    /// Modifying the regions might break the constraints of the mapping (see [`MemoryMapping`]),
    /// so this function uninitializes the mapping. [`Self::initialize`] must be called again before
    /// further use.
    ///
    /// # Safety
    ///
    /// The memory pointed to by the [`MemoryRegion`]s must point to a valid object live for the
    /// duration of this `MemoryMapping`.
    ///
    /// For `MemoryRegion`s marked mutable, the memory pointed to by the memory region must accept
    /// arbitrary bytes being overwritten without it resulting in unsoundness (due to e.g. broken
    /// internal type invariants.)
    ///
    /// While this mapping is the active mapping of a [`ContextObject`], the
    /// [`ContextObject::handle_access_violation`] implementation must return with its
    /// [`MemoryRegion`] unmodified, or set to another [`MemoryRegion`] satisfying the requirements
    /// above.
    pub unsafe fn get_regions_mut(&mut self) -> &mut [MemoryRegion] {
        self.header.initialized = false;
        &mut self.regions
    }

    /// Replaces the `MemoryRegion` at the given index
    ///
    /// # Safety
    ///
    /// Refer to [`MemoryMapping::get_regions_mut`].
    #[inline(always)]
    pub unsafe fn replace_region(
        &mut self,
        index: usize,
        region: MemoryRegion,
    ) -> Result<(), EbpfError> {
        debug_assert!(self.header.initialized);
        let regions = self.get_regions();
        let next_region_start = regions
            .get(index.saturating_add(1))
            .map_or(u64::MAX, |next_region| next_region.vm_addr);
        if index >= regions.len()
            || regions[index].vm_addr != region.vm_addr
            || region.vm_addr_range().end > next_region_start
            || (index < self.header.aligned_regions
                && region.aligned_region_slot_for_last_address(self.header.virtual_address_bits)
                    != index as u64)
        {
            return Err(EbpfError::InvalidMemoryRegion(index));
        }
        self.regions[index] = region;
        self.header.cache.get_mut().flush();
        Ok(())
    }

    /// Initializes the `MemoryMapping` data structures for translation.
    ///
    /// Recalculates the aligned-unaligned region split point. The regions must not overlap.
    pub fn initialize(&mut self) -> Result<(), EbpfError> {
        self.header.initialized = false;
        self.header.cache.get_mut().flush();
        let bits = self.header.virtual_address_bits;
        let regions = &mut self.regions;
        regions.sort();
        for index in 1..regions.len() {
            if regions[index.saturating_sub(1)].vm_addr_range().end > regions[index].vm_addr {
                return Err(EbpfError::InvalidMemoryRegion(index));
            }
        }
        let aligned_regions = regions
            .iter()
            .enumerate()
            .position(|(index, region)| {
                let slot = index as u64;
                region.vm_addr != slot.wrapping_shl(bits)
                    || region.aligned_region_slot_for_last_address(bits) != slot
            })
            .unwrap_or(regions.len());
        let aligned_memory_regions = self.header.sbpf_version.aligned_memory_regions();
        if aligned_regions < aligned_memory_regions.min(regions.len()) {
            return Err(EbpfError::InvalidMemoryRegion(aligned_regions));
        }
        self.recompute_aligned_split(aligned_regions);
        self.header.initialized = true;
        Ok(())
    }

    /// Updates the fields that support optimized lookup implementation.
    fn recompute_aligned_split(&mut self, aligned_regions: usize) {
        self.header.aligned_regions = aligned_regions;
        self.header.aligned_addr_end =
            (aligned_regions as u64).saturating_mul(self.header.slot_size());
        let unaligned_regions = self.regions.len().saturating_sub(aligned_regions);
        if self.header.region_addresses.len() != unaligned_regions {
            self.header.region_addresses = vec![0; unaligned_regions].into_boxed_slice();
            self.header.region_index_lookup = vec![0; unaligned_regions].into_boxed_slice();
        }
        self.construct_eytzinger_order(0, 0);
    }

    /// Fills `region_addresses` and `region_index_lookup` for the unaligned regions.
    fn construct_eytzinger_order(&mut self, mut in_index: usize, out_index: usize) -> usize {
        if out_index >= self.header.region_addresses.len() {
            return in_index;
        }
        in_index =
            self.construct_eytzinger_order(in_index, out_index.saturating_mul(2).saturating_add(1));
        let region_index = self.header.aligned_regions.saturating_add(in_index);
        self.header.region_addresses[out_index] = self.regions[region_index].vm_addr;
        self.header.region_index_lookup[out_index] = region_index;
        self.construct_eytzinger_order(
            in_index.saturating_add(1),
            out_index.saturating_mul(2).saturating_add(2),
        )
    }

    /// The error for an access of `len` bytes at `vm_addr` that is not allowed.
    #[cold]
    #[inline(never)]
    pub fn generate_access_violation(
        &self,
        access_type: AccessType,
        vm_addr: u64,
        len: u64,
    ) -> EbpfError {
        let stack_frame = (vm_addr as i64)
            .saturating_sub(ebpf::MM_STACK_START as i64)
            .checked_div(self.header.stack_frame_size)
            .unwrap_or(0);
        if !self.header.sbpf_version.manual_stack_frame_bump()
            && (-1..self.header.max_call_depth.saturating_add(1)).contains(&stack_frame)
        {
            EbpfError::StackAccessViolation(access_type, vm_addr, len, stack_frame)
        } else {
            let allocated = self
                .find_region(vm_addr)
                .is_some_and(|(_index, region)| region.vm_addr_range().contains(&vm_addr));
            let region_name = match vm_addr & (!ebpf::MM_BYTECODE_START.saturating_sub(1)) {
                _ if !allocated => "unallocated",
                ebpf::MM_BYTECODE_START => "program",
                ebpf::MM_STACK_START => "stack",
                ebpf::MM_HEAP_START => "heap",
                ebpf::MM_INPUT_START => "input",
                _ => "allocated",
            };
            EbpfError::AccessViolation(access_type, vm_addr, len, region_name)
        }
    }
}

// `#[cold]`, `#[inline(never)]` have been experimentally determined to improve mapping function
// throughput.
// In the future using a `rust-cold` calling convention would help this further.
#[cold]
#[inline(never)]
fn invoke_access_violation_handler_then_map<C: ContextObject>(
    context_object: &mut C,
    access_type: AccessType,
    vm_addr: u64,
    len: u32,
) -> StableResult<HostBuffer, EbpfError> {
    let len64 = u64::from(len);
    let memory_mapping = context_object.active_mapping();
    let regions = memory_mapping.get_regions();
    let Some((region_index, region)) = memory_mapping.find_region(vm_addr) else {
        debug_assert!(memory_mapping.find_region(vm_addr).is_none());
        return StableResult::Err(memory_mapping.generate_access_violation(
            access_type,
            vm_addr,
            len64,
        ));
    };
    let mut region = region.clone();
    let mut max_len = regions
        .get(region_index.saturating_add(1))
        .map_or(u64::MAX, |next_region| next_region.vm_addr)
        .saturating_sub(region.vm_addr);
    if region_index < memory_mapping.header.aligned_regions {
        // Aligned regions cannot exceed its slot boundaries.
        max_len = max_len.min(memory_mapping.header.slot_size());
    }
    context_object.handle_access_violation(&mut region, max_len, access_type, vm_addr, len64);
    let memory_mapping = context_object.active_mapping();
    if let Some(host_buffer) = region.vm_to_host_buffer(access_type, vm_addr, len) {
        if let Err(err) = unsafe { memory_mapping.replace_region(region_index, region) } {
            return StableResult::Err(err);
        }
        return StableResult::Ok(host_buffer);
    }
    // The handler did not change the region in the mapping, so the original one still applies.
    StableResult::Err(memory_mapping.generate_access_violation(access_type, vm_addr, len64))
}

/// Map virtual memory to host memory and potentially call
/// [`ContextObject::handle_access_violation`].
///
/// This requires the [MemoryMapping] to be mutable and
/// can cause previously translated addresses to become invalid.
pub fn map_with_access_violation_handler<C: ContextObject>(
    context_object: &mut C,
    access_type: AccessType,
    vm_addr: u64,
    len: u32,
) -> StableResult<HostBuffer, EbpfError> {
    let memory_mapping = context_object.active_mapping();
    match memory_mapping.map(access_type, vm_addr, len) {
        StableResult::Ok(host_buffer) => StableResult::Ok(host_buffer),
        // SUBTLE: Binding the error (instead of `_`) moves it out, so that the fast path does not
        // call the drop glue of the whole result.
        StableResult::Err(_error) => {
            invoke_access_violation_handler_then_map(context_object, access_type, vm_addr, len)
        }
    }
}

/// Fast, small linear cache used to speed up unaligned memory mapping.
#[derive(Debug)]
struct MappingCache {
    // The cached entries.
    entries: [(Range<u64>, usize); MappingCache::SIZE],
    // Index of the last accessed memory region.
    //
    // New entries are written backwards, so that find() can always scan
    // forward which is faster.
    head: usize,
}

impl MappingCache {
    // must be a power of two
    const SIZE: usize = 4;

    fn new() -> MappingCache {
        MappingCache {
            entries: array::from_fn(|_| (0..0, 0)),
            head: 0,
        }
    }

    #[inline]
    fn find(&self, vm_addr: u64) -> Option<usize> {
        for i in 0..Self::SIZE {
            let index = self.head.wrapping_add(i) % Self::SIZE;
            // SAFETY:
            // index is guaranteed to be between 0..Self::SIZE
            let (vm_range, region_index) = unsafe { self.entries.get_unchecked(index) };
            if vm_range.contains(&vm_addr) {
                return Some(*region_index);
            }
        }

        None
    }

    #[inline]
    fn insert(&mut self, vm_range: Range<u64>, region_index: usize) {
        self.head = self.head.wrapping_sub(1) % Self::SIZE;
        // SAFETY:
        // self.head is guaranteed to be between 0..Self::SIZE
        unsafe { *self.entries.get_unchecked_mut(self.head) = (vm_range, region_index) };
    }

    #[inline]
    fn flush(&mut self) {
        self.entries = array::from_fn(|_| (0..0, 0));
        self.head = 0;
    }
}

#[cfg(test)]
mod test {
    use crate::{assert_error, program::BuiltinProgram, test_utils::TestContextObject, vm::EbpfVm};
    use std::{cell::RefCell, rc::Rc};

    use super::*;

    unsafe fn sbpfv3_mapping_input_regions(
        input_regions: Vec<MemoryRegion>,
    ) -> Result<Box<MemoryMapping>, EbpfError> {
        let version = SBPFVersion::V3;
        let aligned = version.aligned_memory_regions();
        let mut mapping = MemoryMapping::new(
            aligned.saturating_add(input_regions.len()),
            &Config::default(),
            version,
        );
        unsafe { mapping.get_regions_mut()[aligned..].clone_from_slice(&input_regions) };
        mapping.initialize()?;
        Ok(mapping)
    }

    #[test]
    fn test_mapping_cache() {
        let mut cache = MappingCache::new();
        assert_eq!(cache.find(0), None);

        let mut ranges = vec![10u64..20, 20..30, 30..40, 40..50];
        for (region, range) in ranges.iter().cloned().enumerate() {
            cache.insert(range, region);
        }
        for (region, range) in ranges.iter().enumerate() {
            if region > 0 {
                assert_eq!(cache.find(range.start - 1), Some(region - 1));
            } else {
                assert_eq!(cache.find(range.start - 1), None);
            }
            assert_eq!(cache.find(range.start), Some(region));
            assert_eq!(cache.find(range.start + 1), Some(region));
            assert_eq!(cache.find(range.end - 1), Some(region));
            if region < 3 {
                assert_eq!(cache.find(range.end), Some(region + 1));
            } else {
                assert_eq!(cache.find(range.end), None);
            }
        }

        cache.insert(50..60, 4);
        ranges.push(50..60);
        for (region, range) in ranges.iter().enumerate() {
            if region == 0 {
                assert_eq!(cache.find(range.start), None);
                continue;
            }
            if region > 1 {
                assert_eq!(cache.find(range.start - 1), Some(region - 1));
            } else {
                assert_eq!(cache.find(range.start - 1), None);
            }
            assert_eq!(cache.find(range.start), Some(region));
            assert_eq!(cache.find(range.start + 1), Some(region));
            assert_eq!(cache.find(range.end - 1), Some(region));
            if region < 4 {
                assert_eq!(cache.find(range.end), Some(region + 1));
            } else {
                assert_eq!(cache.find(range.end), None);
            }
        }
    }

    #[test]
    fn test_mapping_cache_flush() {
        let mut cache = MappingCache::new();
        assert_eq!(cache.find(0), None);
        cache.insert(0..10, 0);
        assert_eq!(cache.find(0), Some(0));
        cache.flush();
        assert_eq!(cache.find(0), None);
    }

    #[test]
    fn test_map_empty() {
        let config = Config::default();
        let m = MemoryMapping::new(0, &config, SBPFVersion::V3);
        assert_error!(
            m.map(AccessType::Load, ebpf::MM_REGION_SIZE, 8),
            "AccessViolation"
        );
    }

    #[test]
    fn test_region_byte_bounds() {
        let mem = [0u8; 8];
        let region = MemoryRegion::new(&raw const mem[..], 0);
        assert_eq!(
            region.vm_to_host_buffer(AccessType::Load, 0, 1),
            Some(HostBuffer::Immutable(&raw const mem[..1]))
        );
        assert_eq!(
            region.vm_to_host_buffer(AccessType::Load, 7, 1),
            Some(HostBuffer::Immutable(&raw const mem[7..]))
        );
        assert_eq!(region.vm_to_host_buffer(AccessType::Load, 8, 1), None);
        assert!(region
            .vm_to_host_buffer(AccessType::Load, 8, 0)
            .unwrap()
            .is_empty());
        assert_eq!(region.vm_to_host_buffer(AccessType::Load, 7, 2), None);
        assert_eq!(
            region.vm_to_host_buffer(AccessType::Load, u64::MAX, 1),
            None
        );
        assert_eq!(
            region.vm_to_host_buffer(AccessType::Load, u64::MAX - 1, 1),
            None
        );
        assert_eq!(
            region.vm_to_host_buffer(AccessType::Load, 1, u32::MAX),
            None
        );

        let empty = MemoryRegion::new_empty(0);
        assert_eq!(empty.vm_to_host_buffer(AccessType::Load, 0, 1), None);
        assert!(empty
            .vm_to_host_buffer(AccessType::Load, 0, 0)
            .unwrap()
            .is_empty());

        assert!(!empty.host_buffer().is_mutable());

        let region = MemoryRegion::new(&raw const mem[..], u64::MAX - 7);
        assert_eq!(
            region.vm_to_host_buffer(AccessType::Load, u64::MAX, 1),
            Some(HostBuffer::Immutable(&raw const mem[7..]))
        );
        assert_eq!(
            region.vm_to_host_buffer(AccessType::Load, u64::MAX - 8, 1),
            None
        );
    }

    #[test]
    #[allow(clippy::reversed_empty_ranges)]
    fn test_host_buffer_get() {
        let mem = [0u8; 4];
        let buf = HostBuffer::Immutable(&raw const mem[..]);
        assert_eq!(
            buf.get(1..3),
            Some(HostBuffer::Immutable(&raw const mem[1..3]))
        );
        // A reversed range must not produce a subslice, even if `start` is out of bounds.
        assert_eq!(buf.get(3..1), None);
        assert_eq!(buf.get(6..0), None);
    }

    #[test]
    fn test_unaligned_map_overlap() {
        let mem1 = [1, 2, 3, 4];
        let mem2 = [5, 6];
        let addr2 = ebpf::MM_INPUT_START + mem1.len() as u64;
        let regions = vec![
            MemoryRegion::new(&raw const mem1, ebpf::MM_INPUT_START),
            MemoryRegion::new(&raw const mem2, addr2 - 1),
        ];
        assert_error!(
            unsafe { sbpfv3_mapping_input_regions(regions) },
            "InvalidMemoryRegion(6)"
        );
        let regions = vec![
            MemoryRegion::new(&raw const mem1, ebpf::MM_INPUT_START),
            MemoryRegion::new(&raw const mem2, addr2),
        ];
        assert!(unsafe { sbpfv3_mapping_input_regions(regions) }.is_ok());
    }

    #[test]
    fn test_unaligned_map() {
        let mut mem1 = [11];
        let mem2 = [22, 22];
        let mem3 = [33];
        let mem4 = [44, 44];
        let addr1 = ebpf::MM_INPUT_START;
        let addr2 = addr1 + mem1.len() as u64;
        let addr3 = addr2 + mem2.len() as u64;
        let addr4 = addr3 + mem3.len() as u64;
        let addr_end = addr4 + mem4.len() as u64;
        let regions = vec![
            MemoryRegion::new(&raw mut mem1, addr1),
            MemoryRegion::new(&raw const mem2, addr2),
            MemoryRegion::new(&raw const mem3, addr3),
            MemoryRegion::new(&raw const mem4, addr4),
        ];
        let m = unsafe { sbpfv3_mapping_input_regions(regions).unwrap() };

        assert_eq!(
            m.map(AccessType::Load, addr1, 1).unwrap().ptr().addr(),
            mem1.as_ptr().addr()
        );

        assert_eq!(
            m.map(AccessType::Store, addr1, 1).unwrap().ptr().addr(),
            mem1.as_ptr().addr()
        );

        assert_error!(m.map(AccessType::Load, addr1, 2), "AccessViolation");

        assert_eq!(
            m.map(AccessType::Load, addr2, 1).unwrap().ptr().addr(),
            mem2.as_ptr().addr()
        );

        assert_eq!(
            m.map(AccessType::Load, addr3, 1).unwrap().ptr().addr(),
            mem3.as_ptr().addr()
        );

        assert_eq!(
            m.map(AccessType::Load, addr4, 1).unwrap().ptr().addr(),
            mem4.as_ptr().addr()
        );

        assert_error!(m.map(AccessType::Load, addr_end, 1), "AccessViolation");
    }

    #[test]
    fn test_unaligned_region() {
        let mut mem1 = [0xFF; 4];
        let mem2 = [0xDD; 4];
        let regions = vec![
            MemoryRegion::new(&raw mut mem1, ebpf::MM_INPUT_START),
            MemoryRegion::new(&raw const mem2, ebpf::MM_INPUT_START + 4),
        ];
        let m = unsafe { sbpfv3_mapping_input_regions(regions).unwrap() };
        assert!(m
            .find_region(ebpf::MM_INPUT_START - 1)
            .unwrap()
            .1
            .is_empty());
        let mem1_host = HostBuffer::Mutable(&raw mut mem1[..]);
        let (_, region) = m.find_region(ebpf::MM_INPUT_START).unwrap();
        assert_eq!(mem1_host, region.host_buffer());
        let (_, region) = m.find_region(ebpf::MM_INPUT_START + 3).unwrap();
        assert_eq!(mem1_host, region.host_buffer());
        let mem2_host = HostBuffer::Immutable(&raw const mem2[..]);
        let (_, region) = m.find_region(ebpf::MM_INPUT_START + 4).unwrap();
        assert_eq!(mem2_host, region.host_buffer());
        let (_, region) = m.find_region(ebpf::MM_INPUT_START + 7).unwrap();
        assert_eq!(mem2_host, region.host_buffer());
        assert!(m.find_region(ebpf::MM_INPUT_START + 8).is_some());
    }

    #[test]
    fn test_aligned_region() {
        let config = Config::default();

        let mut mem1 = [0xFF; 4];
        let mem2 = [0xDD; 4];
        let regions = vec![
            MemoryRegion::new_empty(0),
            MemoryRegion::new(&raw mut mem1, ebpf::MM_REGION_SIZE),
            MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE * 2),
        ];
        let m = unsafe { MemoryMapping::from_regions(regions, &config, SBPFVersion::V4).unwrap() };
        assert_eq!(m.find_region(ebpf::MM_REGION_SIZE - 1).unwrap().1.len(), 0);
        let mem1_host = HostBuffer::Mutable(&raw mut mem1[..]);
        let (_, region) = m.find_region(ebpf::MM_REGION_SIZE).unwrap();
        assert_eq!(mem1_host, region.host_buffer());
        let (_, region) = m.find_region(ebpf::MM_REGION_SIZE + 3).unwrap();
        assert_eq!(mem1_host, region.host_buffer());
        assert!(m.find_region(ebpf::MM_REGION_SIZE + 4).is_some());
        let mem2_host = HostBuffer::Immutable(&raw const mem2[..]);
        let (_, region) = m.find_region(ebpf::MM_REGION_SIZE * 2).unwrap();
        assert_eq!(mem2_host, region.host_buffer());
        let (_, region) = m.find_region(ebpf::MM_REGION_SIZE * 2 + 3).unwrap();
        assert_eq!(mem2_host, region.host_buffer());
        assert!(m.find_region(ebpf::MM_REGION_SIZE * 3 + 4).is_none());
    }

    #[test]
    fn test_unaligned_map_load() {
        let mem1 = [0x11, 0x22];
        let mem2 = [0x33];
        let regions = vec![
            MemoryRegion::new(&raw const mem1, ebpf::MM_INPUT_START),
            MemoryRegion::new(&raw const mem2, ebpf::MM_INPUT_START + mem1.len() as u64),
        ];
        let mut m = unsafe { sbpfv3_mapping_input_regions(regions).unwrap() };

        assert_eq!(
            m.load_first_attempt::<u16>(ebpf::MM_INPUT_START).unwrap(),
            0x2211
        );
        assert_eq!(m.load_first_attempt::<u32>(ebpf::MM_INPUT_START), None);
        assert_eq!(m.load_first_attempt::<u32>(ebpf::MM_INPUT_START + 4), None);
    }

    #[test]
    fn test_unaligned_map_store() {
        let mut mem1 = [0xff, 0xff];
        let mut mem2 = [0xff];
        let regions = vec![
            MemoryRegion::new(&raw mut mem1, ebpf::MM_INPUT_START),
            MemoryRegion::new(&raw mut mem2, ebpf::MM_INPUT_START + mem1.len() as u64),
        ];
        let mut m = unsafe { sbpfv3_mapping_input_regions(regions).unwrap() };

        assert!(m.store_first_attempt(0x1122u16, ebpf::MM_INPUT_START));
        assert_eq!(
            m.load_first_attempt::<u16>(ebpf::MM_INPUT_START).unwrap(),
            0x1122
        );

        assert!(!m.store_first_attempt(0x33445566u32, ebpf::MM_INPUT_START));
    }

    #[test]
    fn test_unaligned_map_store_out_of_bounds() {
        let mut mem1 = [0xFF];
        let region = MemoryRegion::new(&raw mut mem1, ebpf::MM_INPUT_START);
        let mut m = unsafe { sbpfv3_mapping_input_regions(vec![region]).unwrap() };
        assert!(m.store_first_attempt(0x11u8, ebpf::MM_INPUT_START));
        assert!(!m.store_first_attempt(0x11u8, ebpf::MM_INPUT_START - 1));
        assert!(!m.store_first_attempt(0x11u8, ebpf::MM_INPUT_START + 1));
        // this gets us line coverage for the case where we're completely
        // outside the address space (the case above is just on the edge)
        assert!(!m.store_first_attempt(0x11u8, ebpf::MM_INPUT_START + 2));

        let mut mem1 = [0xFF; 4];
        let mut mem2 = [0xDD; 4];
        let regions = vec![
            MemoryRegion::new(&raw mut mem1, ebpf::MM_INPUT_START),
            MemoryRegion::new(&raw mut mem2, ebpf::MM_INPUT_START + 4),
        ];
        let mut m = unsafe { sbpfv3_mapping_input_regions(regions).unwrap() };
        assert!(!m.store_first_attempt(0x1122334455667788u64, ebpf::MM_INPUT_START));
    }

    #[test]
    fn test_unaligned_map_load_out_of_bounds() {
        let mem1 = [0xff];
        let region = MemoryRegion::new(&raw const mem1, ebpf::MM_INPUT_START);
        let mut m = unsafe { sbpfv3_mapping_input_regions(vec![region]).unwrap() };
        assert_eq!(
            m.load_first_attempt::<u8>(ebpf::MM_INPUT_START).unwrap(),
            0xff
        );
        assert_eq!(m.load_first_attempt::<u8>(ebpf::MM_INPUT_START - 1), None);
        assert_eq!(m.load_first_attempt::<u8>(ebpf::MM_INPUT_START + 1), None);
        assert_eq!(m.load_first_attempt::<u8>(ebpf::MM_INPUT_START + 2), None);

        let mem1 = [0xFF; 4];
        let mem2 = [0xDD; 4];
        let regions = vec![
            MemoryRegion::new(&raw const mem1, ebpf::MM_INPUT_START),
            MemoryRegion::new(&raw const mem2, ebpf::MM_INPUT_START + 4),
        ];
        let mut m = unsafe { sbpfv3_mapping_input_regions(regions).unwrap() };
        assert_eq!(m.load_first_attempt::<u64>(ebpf::MM_INPUT_START), None);
    }

    #[test]
    #[should_panic(expected = "AccessViolation")]
    fn test_store_readonly() {
        let mut mem1 = [0xff, 0xff];
        let mem2 = [0xff, 0xff];
        let regions = vec![
            MemoryRegion::new(&raw mut mem1, ebpf::MM_INPUT_START),
            MemoryRegion::new(&raw const mem2, ebpf::MM_INPUT_START + mem1.len() as u64),
        ];
        let m = unsafe { sbpfv3_mapping_input_regions(regions).unwrap() };
        m.map(AccessType::Store, ebpf::MM_INPUT_START, 4).unwrap();
    }

    #[test]
    fn test_unaligned_map_replace_region() {
        let mem1 = [11];
        let mem2 = [22, 22];
        let mem3 = [33];
        let addr1 = ebpf::MM_INPUT_START;
        let addr2 = addr1 + mem1.len() as u64;
        let regions = vec![
            MemoryRegion::new(&raw const mem1, addr1),
            MemoryRegion::new(&raw const mem2, addr2),
        ];
        let mut m = unsafe { sbpfv3_mapping_input_regions(regions).unwrap() };

        assert_eq!(
            m.map(AccessType::Load, addr1, 1).unwrap().ptr().addr(),
            mem1.as_ptr().addr()
        );

        assert_eq!(
            m.map(AccessType::Load, addr2, 1).unwrap().ptr().addr(),
            mem2.as_ptr().addr()
        );

        let region = MemoryRegion::new(&raw const mem3, addr2);
        assert_error!(
            unsafe { m.replace_region(7, region) },
            "InvalidMemoryRegion(7)"
        );

        let region_index = m
            .get_regions()
            .iter()
            .position(|mem| mem.vm_addr == addr2)
            .unwrap();

        // old.vm_addr != new.vm_addr
        let region = MemoryRegion::new(&raw const mem3, addr2 + 1);
        assert_error!(
            unsafe { m.replace_region(region_index, region) },
            "InvalidMemoryRegion({})",
            region_index
        );

        let region = MemoryRegion::new(&raw const mem3, addr2);
        unsafe { m.replace_region(region_index, region).unwrap() };

        assert_eq!(
            m.map(AccessType::Load, addr2, 1).unwrap().ptr().addr(),
            mem3.as_ptr().addr()
        );
    }

    #[test]
    fn test_aligned_map_replace_region() {
        let config = Config::default();
        let mem1 = [11];
        let mem2 = [22, 22];
        let mem3 = [33, 33];
        let addr2 = ebpf::MM_REGION_SIZE * 2;
        let regions = vec![
            MemoryRegion::new_empty(0),
            MemoryRegion::new(&raw const mem1, ebpf::MM_REGION_SIZE),
            MemoryRegion::new(&raw const mem2, addr2),
        ];
        let mut m =
            unsafe { MemoryMapping::from_regions(regions, &config, SBPFVersion::V4).unwrap() };

        assert_eq!(
            m.map(AccessType::Load, addr2, 1).unwrap().ptr().addr(),
            mem2.as_ptr().addr()
        );

        // index > regions.len()
        let region = MemoryRegion::new(&raw const mem3, addr2);
        assert_error!(
            unsafe { m.replace_region(3, region) },
            "InvalidMemoryRegion(3)"
        );

        // index != addr >> VIRTUAL_ADDRESS_BITS
        let region = MemoryRegion::new(&raw const mem3, ebpf::MM_REGION_SIZE * 3);
        assert_error!(
            unsafe { m.replace_region(2, region) },
            "InvalidMemoryRegion(2)"
        );

        // index + len != addr >> VIRTUAL_ADDRESS_BITS
        let region = MemoryRegion::new(&raw const mem3, ebpf::MM_REGION_SIZE * 3 - 1);
        assert_error!(
            unsafe { m.replace_region(2, region) },
            "InvalidMemoryRegion(2)"
        );

        let region = MemoryRegion::new(&raw const mem3, addr2);
        unsafe { m.replace_region(2, region).unwrap() };

        assert_eq!(
            m.map(AccessType::Load, addr2, 1).unwrap().ptr().addr(),
            mem3.as_ptr().addr()
        );
    }

    #[test]
    fn test_aligned_initialize() {
        for region_size in [128 * 1024 * 1024, 256 * 1024 * 1024] {
            let config = Config {
                aligned_region_size: region_size as usize,
                ..Config::default()
            };
            let mut mem1 = [1u8; 4];
            let mem2 = [2u8; 4];
            let regions = vec![
                MemoryRegion::new(&raw mut mem1[..], 0),
                MemoryRegion::new_empty(region_size),
                MemoryRegion::new(&raw const mem2[..], region_size * 2),
            ];
            let mapping =
                unsafe { MemoryMapping::from_regions(regions, &config, SBPFVersion::V4) }.unwrap();
            // the gap at slot 1 is filled with an empty region
            assert_eq!(mapping.get_regions().len(), 3);
            assert_eq!(mapping.get_regions()[1].vm_addr, region_size);
            assert_eq!(mapping.get_regions()[1].len(), 0);
            let mem1_host = HostBuffer::Mutable(&raw mut mem1[..]);
            let region = &mapping.get_regions()[0];
            assert_eq!(mem1_host, region.host_buffer());
            let mem2_host = HostBuffer::Immutable(&raw const mem2[..]);
            let region = &mapping.get_regions()[2];
            assert_eq!(mem2_host, region.host_buffer());

            let regions = vec![
                MemoryRegion::new(&raw mut mem1[..], 0),
                MemoryRegion::new(&raw const mem2[..], region_size / 2),
            ];
            assert_error!(
                unsafe { MemoryMapping::from_regions(regions, &config, SBPFVersion::V4) },
                "InvalidMemoryRegion(1)"
            );
        }
    }

    #[test]
    fn test_aligned_find_region() {
        for region_size in [128 * 1024 * 1024, 256 * 1024 * 1024] {
            let config = Config {
                aligned_region_size: region_size as usize,
                ..Config::default()
            };
            let mem1 = [1u8; 4];
            let mem2 = [2u8; 4];
            let regions = vec![
                MemoryRegion::new(&raw const mem1[..], 0),
                MemoryRegion::new_empty(region_size),
                MemoryRegion::new(&raw const mem2[..], region_size * 2),
            ];
            let mapping =
                unsafe { MemoryMapping::from_regions(regions, &config, SBPFVersion::V4) }.unwrap();
            // slot 0
            let mem1_host = HostBuffer::Immutable(&raw const mem1[..]);
            let (_, region) = mapping.find_region(0).unwrap();
            assert_eq!(mem1_host, region.host_buffer());
            let (_, region) = mapping.find_region(region_size - 1).unwrap();
            assert_eq!(mem1_host, region.host_buffer());
            // slot 1 is the empty region inserted by initialize()
            assert_eq!(mapping.find_region(region_size).unwrap().0, 1);
            assert_eq!(mapping.find_region(region_size * 2 - 1).unwrap().1.len(), 0);
            // slot 2
            let mem2_host = HostBuffer::Immutable(&raw const mem2[..]);
            let (_, region) = mapping.find_region(region_size * 2).unwrap();
            assert_eq!(mem2_host, region.host_buffer());
            let (_, region) = mapping.find_region(region_size * 3 - 1).unwrap();
            assert_eq!(mem2_host, region.host_buffer());
            // beyond the last region
            assert!(mapping.find_region(region_size * 3).is_none());
        }
    }

    #[test]
    fn test_aligned_replace_region_slots() {
        for region_size in [128 * 1024 * 1024, 256 * 1024 * 1024] {
            let config = Config {
                aligned_region_size: region_size as usize,
                ..Config::default()
            };
            let mem1 = [1u8; 4];
            let mem2 = [2u8; 4];
            let mem3 = [3u8; 4];
            let regions = vec![
                MemoryRegion::new(&raw const mem1[..], 0),
                MemoryRegion::new_empty(region_size),
                MemoryRegion::new(&raw const mem2[..], region_size * 2),
            ];
            let mut mapping =
                unsafe { MemoryMapping::from_regions(regions, &config, SBPFVersion::V4) }.unwrap();

            // index != addr >> VIRTUAL_ADDRESS_BITS
            assert_error!(
                unsafe { mapping.replace_region(1, MemoryRegion::new(&raw const mem3[..], 0)) },
                "InvalidMemoryRegion(1)"
            );

            // the region spans two slots
            let region = MemoryRegion::new(&raw const mem3[..], region_size * 3 - 2);
            assert_error!(
                unsafe { mapping.replace_region(2, region) },
                "InvalidMemoryRegion(2)"
            );

            // a valid replacement within slot 2
            let region = MemoryRegion::new(&raw const mem3[..], region_size * 2);
            unsafe { mapping.replace_region(2, region).unwrap() };
            let mem3_host = HostBuffer::Immutable(&raw const mem3[..]);
            let (_, region) = mapping.find_region(region_size * 2).unwrap();
            assert_eq!(mem3_host, region.host_buffer());
        }
    }

    #[test]
    fn test_access_violation_handler_map() {
        let config = Config::default();
        let addr = ebpf::MM_REGION_SIZE;
        let original = [11, 22];
        let copied = Rc::new(RefCell::new(Vec::new()));
        let mut regions = vec![
            MemoryRegion::new_empty(0),
            MemoryRegion::new(&raw const original, addr),
        ];
        regions[1].access_violation_handler_payload = Some(0);

        let c = Rc::clone(&copied);
        let mut context_object = TestContextObject::new(0);
        context_object.memory_mapping =
            unsafe { MemoryMapping::from_regions(regions, &config, SBPFVersion::V3).unwrap() };
        context_object.access_violation_handler = Some(Box::new(move |_, region, _, _, _, _| {
            let mut vec = c.borrow_mut();
            vec.extend_from_slice(&original);
            // SAFETY: `c` is kept alive by the handler for as long as the mapping is.
            unsafe { region.redirect(&raw mut vec[..]) };
        }));

        assert_eq!(
            map_with_access_violation_handler(&mut context_object, AccessType::Load, addr, 1)
                .unwrap()
                .ptr()
                .addr(),
            original.as_ptr().addr()
        );
        assert_eq!(
            map_with_access_violation_handler(&mut context_object, AccessType::Store, addr, 1)
                .unwrap()
                .ptr()
                .addr(),
            copied.borrow().as_ptr().addr()
        );
    }

    #[test]
    fn test_access_violation_handler_load_store() {
        let config = Config::default();
        let addr = ebpf::MM_REGION_SIZE;
        let loader = std::sync::Arc::new(BuiltinProgram::new_mock());
        let original = [11, 22];
        let copied = Rc::new(RefCell::new(Vec::new()));
        let mut regions = vec![
            MemoryRegion::new_empty(0),
            MemoryRegion::new(&raw const original, addr),
        ];
        regions[1].access_violation_handler_payload = Some(0);

        let c = Rc::clone(&copied);
        let mut context_object = TestContextObject::new(0);
        context_object.memory_mapping =
            unsafe { MemoryMapping::from_regions(regions, &config, SBPFVersion::V3).unwrap() };
        context_object.access_violation_handler = Some(Box::new(move |_, region, _, _, _, _| {
            let mut vec = c.borrow_mut();
            vec.extend_from_slice(&original);
            // SAFETY: `c` is kept alive by the handler for as long as the mapping is.
            unsafe { region.redirect(&raw mut vec[..]) };
        }));
        let sbpf_version = *config.enabled_sbpf_versions.end();
        let mut vm = EbpfVm::new(loader, sbpf_version, &mut context_object, 0);

        assert_eq!(
            vm.memory()
                .map(AccessType::Load, addr, 1)
                .unwrap()
                .ptr()
                .addr(),
            original.as_ptr().addr()
        );
        assert_eq!(vm.memory().load_first_attempt::<u8>(addr).unwrap(), 11);
        assert_eq!(vm.memory().load_first_attempt::<u8>(addr + 1).unwrap(), 22);
        assert!(copied.borrow().is_empty());

        MemoryMapping::store_second_attempt(33u8, addr, vm.encrypted_host_address());
        assert_eq!(original[0], 11);
        assert_eq!(vm.memory().load_first_attempt::<u8>(addr).unwrap(), 33);
        assert_eq!(vm.memory().load_first_attempt::<u8>(addr + 1).unwrap(), 22);
    }

    #[test]
    fn test_access_violation_handler_region_id() {
        let config = Config::default();
        let addr = ebpf::MM_REGION_SIZE;
        let loader = std::sync::Arc::new(BuiltinProgram::new_mock());
        let original1 = [11, 22];
        let original2 = [33, 44];
        let copied = Rc::new(RefCell::new(Vec::new()));

        let mut regions = vec![
            MemoryRegion::new_empty(0),
            MemoryRegion::new(&raw const original1, addr),
            MemoryRegion::new(&raw const original2, addr * 2),
        ];
        regions[1].access_violation_handler_payload = Some(42);

        let c = Rc::clone(&copied);
        let mut context_object = TestContextObject::new(0);
        context_object.memory_mapping =
            unsafe { MemoryMapping::from_regions(regions, &config, SBPFVersion::V3).unwrap() };
        context_object.access_violation_handler = Some(Box::new(move |_, region, _, _, _, _| {
            // check that the argument passed to MemoryRegion::new is then passed to the
            // callback
            assert_eq!(region.access_violation_handler_payload, Some(42));
            let mut vec = c.borrow_mut();
            vec.extend_from_slice(&original1);
            // SAFETY: `c` is kept alive by the handler for as long as the mapping is.
            unsafe { region.redirect(&raw mut vec[..]) };
        }));
        let sbpf_version = *config.enabled_sbpf_versions.end();
        let mut vm = EbpfVm::new(loader, sbpf_version, &mut context_object, 0);

        MemoryMapping::store_second_attempt(55u8, addr, vm.encrypted_host_address());
        assert_eq!(original1[0], 11);
        assert_eq!(vm.memory().load_first_attempt::<u8>(addr).unwrap(), 55);
    }

    #[test]
    #[should_panic(expected = "AccessViolation")]
    fn test_map_access_violation_handler_error() {
        let config = Config::default();
        let original = [11, 22];

        let regions = vec![
            MemoryRegion::new_empty(0),
            MemoryRegion::new(&raw const original, ebpf::MM_REGION_SIZE),
        ];
        let m = unsafe { MemoryMapping::from_regions(regions, &config, SBPFVersion::V4).unwrap() };

        m.map(AccessType::Store, ebpf::MM_REGION_SIZE, 1).unwrap();
    }

    #[test]
    #[should_panic(expected = "AccessViolation")]
    fn test_store_access_violation_handler_error() {
        let config = Config::default();
        let original = [11, 22];

        let regions = vec![
            MemoryRegion::new_empty(0),
            MemoryRegion::new(&raw const original, ebpf::MM_REGION_SIZE),
        ];
        let m = unsafe { MemoryMapping::from_regions(regions, &config, SBPFVersion::V4).unwrap() };

        m.map(AccessType::Store, ebpf::MM_REGION_SIZE, 1).unwrap();
    }

    #[test]
    fn test_access_violation_region_identification() {
        let config = Config::default();
        let original = [11, 22];
        let region = 0x10_0000_0000;
        let slot = (region >> ebpf::VIRTUAL_ADDRESS_BITS) as usize;
        let mut m = MemoryMapping::new(slot + 1, &config, SBPFVersion::V4);
        unsafe { m.get_regions_mut()[slot] = MemoryRegion::new(&raw const original, region) };
        m.initialize().unwrap();
        let store_err_inbound = m.map(AccessType::Store, region, 1).unwrap_err();
        assert_eq!(
            store_err_inbound.to_string(),
            "Access violation writing 1 bytes at address 0x1000000000 (in allocated region)"
        );
        let store_err_oob = m.map(AccessType::Load, region + 3, 8).unwrap_err();
        assert_eq!(
            store_err_oob.to_string(),
            "Access violation reading 8 bytes at address 0x1000000003 (in unallocated region)"
        );
    }

    #[test]
    fn v4_aligned_mapping() {
        let config = Config::default();

        let mem = [11, 12];
        let regions = vec![
            MemoryRegion::new_empty(0),
            MemoryRegion::new(&raw const mem, ebpf::MM_REGION_SIZE),
        ];
        let mapping =
            unsafe { MemoryMapping::from_regions(regions, &config, SBPFVersion::V4).unwrap() };

        assert_eq!(mapping.header.aligned_regions, mapping.get_regions().len());
    }

    #[test]
    fn test_aligned_redirect_region() {
        let mem1 = b"solana";
        let mem2 = b"is";
        let mem3 = b"cool";
        let mem4 = b"innit?";
        for region_size in [128 * 1024 * 1024, 256 * 1024 * 1024] {
            let config = Config {
                aligned_region_size: region_size as usize,
                ..Config::default()
            };
            let regions = vec![
                MemoryRegion::new_empty(0),
                MemoryRegion::new(&raw const mem1[..], region_size),
                MemoryRegion::new(&raw const mem2[..], 2 * region_size),
                MemoryRegion::new(&raw const mem3[..], 3 * region_size),
            ];
            let mut mapping =
                unsafe { MemoryMapping::from_regions(regions, &config, SBPFVersion::V4) }.unwrap();
            let (index, region) = mapping.find_region(2 * region_size).unwrap();
            assert_eq!(index, 2);
            assert_eq!(region.host_buffer().ptr().cast::<u8>(), mem2.as_ptr());
            let mut new_region = region.clone();
            unsafe {
                new_region.redirect(&raw const mem4[..]);
                mapping.replace_region(2, new_region).unwrap();
            }

            let (index, region) = mapping.find_region(2 * region_size).unwrap();
            assert_eq!(index, 2);
            assert_eq!(region.host_buffer().ptr().cast::<u8>(), mem4.as_ptr());
        }
    }

    #[test]
    fn test_regression_initialize_flushes_mapping_cache() {
        let (a, b, c) = ([0xaau8; 8], [0xbbu8; 8], [0xccu8; 8]);
        let regions = vec![
            MemoryRegion::new(&raw const a[..], ebpf::MM_INPUT_START),
            MemoryRegion::new(&raw const b[..], ebpf::MM_INPUT_START + 8),
            MemoryRegion::new(&raw const c[..], ebpf::MM_INPUT_START + 16),
        ];
        let mut mapping = unsafe { sbpfv3_mapping_input_regions(regions) }.unwrap();
        assert_eq!(mapping.header.aligned_regions, 5);
        let host = |m: &MemoryMapping, addr| match m.map(AccessType::Load, addr, 8) {
            StableResult::Ok(buffer) => buffer.ptr().cast::<u8>(),
            StableResult::Err(err) => panic!("{:?}", err),
        };

        assert_eq!(host(&mapping, ebpf::MM_INPUT_START + 8), b.as_ptr());
        unsafe {
            mapping.get_regions_mut()[5] =
                MemoryRegion::new(&raw const a[..], ebpf::MM_INPUT_START + 24)
        };
        mapping.initialize().unwrap();
        assert_eq!(host(&mapping, ebpf::MM_INPUT_START + 8), b.as_ptr());
        assert_eq!(host(&mapping, ebpf::MM_INPUT_START + 24), a.as_ptr());
    }

    #[test]
    fn test_aligned_prefix_and_unaligned_regions() {
        let config = Config::default();
        let ro = [1u8; 4];
        let mut stack = [2u8; 4];
        let mut input1 = [3u8; 4];
        let mut input2 = [4u8; 4];
        let regions = vec![
            MemoryRegion::new_empty(0),
            MemoryRegion::new(&raw mut input2, ebpf::MM_INPUT_START + 4),
            MemoryRegion::new(&raw const ro, ebpf::MM_BYTECODE_START),
            MemoryRegion::new(&raw mut input1, ebpf::MM_INPUT_START),
            MemoryRegion::new(&raw mut stack, ebpf::MM_STACK_START),
            MemoryRegion::new_empty(ebpf::MM_HEAP_START),
        ];
        let m = unsafe { MemoryMapping::from_regions(regions, &config, SBPFVersion::V0).unwrap() };
        assert_eq!(m.header.aligned_regions, 5);
        assert_eq!(m.get_regions().len(), 6);
        assert!(m.get_regions()[0].is_empty());
        assert_eq!(m.find_region(ebpf::MM_BYTECODE_START + 3).unwrap().0, 1);
        assert_eq!(m.find_region(ebpf::MM_STACK_START).unwrap().0, 2);
        assert_eq!(m.find_region(ebpf::MM_INPUT_START).unwrap().0, 4);
        assert_eq!(m.find_region(ebpf::MM_INPUT_START + 7).unwrap().0, 5);
        assert!(m.find_region(ebpf::MM_HEAP_START).unwrap().1.is_empty());

        let regions = vec![
            MemoryRegion::new(&raw mut input1, ebpf::MM_INPUT_START),
            MemoryRegion::new(&raw mut input2, ebpf::MM_INPUT_START + 4),
        ];
        assert_error!(
            unsafe { MemoryMapping::from_regions(regions, &config, SBPFVersion::V4) },
            "InvalidMemoryRegion(0)"
        );
    }

    #[test]
    fn test_new_set_initialize() {
        let config = Config::default();
        let mut stack = [1u8; 4];
        let input = [2u8; 4];
        let mut m = MemoryMapping::new(5, &config, SBPFVersion::V4);
        assert_eq!(m.header.aligned_regions, 5);
        unsafe {
            let regions = m.get_regions_mut();
            regions[2] = MemoryRegion::new(&raw mut stack, ebpf::MM_STACK_START);
            regions[4] = MemoryRegion::new(&raw const input, ebpf::MM_INPUT_START);
        }
        m.initialize().unwrap();
        assert_eq!(m.load_first_attempt::<u8>(ebpf::MM_STACK_START), Some(1));
        assert_eq!(
            m.load_first_attempt::<u8>(ebpf::MM_INPUT_START + 3),
            Some(2)
        );
        assert_eq!(m.load_first_attempt::<u8>(ebpf::MM_HEAP_START), None);

        unsafe {
            m.get_regions_mut()[3] = MemoryRegion::new(&raw const input, ebpf::MM_INPUT_START + 8);
        }
        assert_error!(m.initialize(), "InvalidMemoryRegion(3)");
    }
}
