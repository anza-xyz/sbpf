//! This module defines memory regions

use crate::{
    aligned_memory::Pod,
    ebpf,
    error::{EbpfError, ProgramResult, StableResult},
    program::SBPFVersion,
    vm::{Config, ContextObject, EncryptedHostAddressToEbpfVm},
};
use std::fmt::Formatter;
use std::{array, cell::UnsafeCell, fmt, mem, ops::Range, ptr};
use std::{cell::Cell, convert::TryFrom};

/// Callback executed before generate_access_violation()
pub type AccessViolationHandler =
    Box<dyn Fn(&mut dyn ContextObject, &mut MemoryRegion, u64, AccessType, u64, u64)>;
/// Fail always
#[allow(clippy::result_unit_err)]
pub fn default_access_violation_handler(
    _context_object: &mut dyn ContextObject,
    _region: &mut MemoryRegion,
    _region_max_len: u64,
    _access_type: AccessType,
    _vm_addr: u64,
    _len: u64,
) {
}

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
            std::mem::size_of::<T>(),
        ))
    }
}

unsafe impl<T: VmExposableMut> HostMemoryObject for *mut T {
    fn host(self) -> HostBuffer {
        HostBuffer::Mutable(ptr::slice_from_raw_parts_mut(
            self.cast(),
            std::mem::size_of::<T>(),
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
pub enum HostBuffer {
    /// The `MemoryRegion` is read-only.
    Immutable(*const [u8]),
    /// The `MemoryRegion` is writable (`AccessType::Store` is permitted.)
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
    pub fn get(self, range: std::ops::Range<usize>) -> Option<Self> {
        if range.end > self.len() {
            return None;
        }
        let new_len = range.len();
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

    fn with_len(self, len: usize) -> Self {
        use HostBuffer::{Immutable, Mutable};
        match self {
            Immutable(p) => Immutable(ptr::slice_from_raw_parts(p.cast(), len)),
            Mutable(p) => Mutable(ptr::slice_from_raw_parts_mut(p.cast(), len)),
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

const COMMIT_STEP: u64 = 4096;
const MAX_GROWABLE_REGIONS: usize = 2;

#[derive(Default)]
struct PendingCommit {
    region_index: Option<u32>,
    len: Cell<u32>,
}

impl PendingCommit {
    fn raise(&self, len: u32) {
        self.len.set(self.len.get().max(len));
    }
}

/// Memory region for bounds checking and address translation
#[derive(Eq, PartialEq, Clone)]
pub struct MemoryRegion {
    host: HostBuffer,
    /// Length of the whole buffer for a growable region, otherwise 0.
    capacity: u32,
    /// start virtual address
    vm_addr: u64,
    /// User defined payload for the [AccessViolationHandler]
    pub access_violation_handler_payload: Option<u16>,
}

impl MemoryRegion {
    /// Create a VM memory region with host `address` pointing to a `len` bytes of data.
    ///
    /// This region will be made available in the guest at `vm_addr`.
    fn new_internal(host: HostBuffer, vm_addr: u64) -> Self {
        MemoryRegion {
            host,
            capacity: 0,
            vm_addr,
            access_violation_handler_payload: None,
        }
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

    /// Like [`Self::new`], but tracks the prefix of `host` accessed through the mapping, see
    /// [`MemoryMapping::committed_len`]. A mapping holds at most two such regions.
    pub fn new_growable<HO: HostMemoryObject>(host: HO, vm_addr: u64) -> Self {
        let host = host.host();
        MemoryRegion {
            host: host.with_len(0),
            capacity: u32::try_from(host.len()).unwrap(),
            ..Self::new_internal(host, vm_addr)
        }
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
        self.host = host.host();
        self.capacity = 0;
    }

    /// Ensure that this memory region is immutable.
    pub fn make_immutable(&mut self) {
        self.host = self.host.immutable();
    }

    /// Returns the vm address space covered by this MemoryRegion
    pub fn vm_addr_range(&self) -> Range<u64> {
        self.vm_addr..self.vm_addr.saturating_add(self.len() as u64)
    }

    fn committed_vm_addr_range(&self) -> Range<u64> {
        self.vm_addr..self.vm_addr.saturating_add(self.host.len() as u64)
    }

    fn is_growable(&self) -> bool {
        self.capacity != 0
    }

    /// Return the raw slice to the host memory that this memory region points at.
    ///
    /// This can be used to construct a new memory region.
    pub fn host_buffer(&self) -> HostBuffer {
        self.host.with_len(self.len())
    }

    /// Length of this memory region in bytes.
    pub fn len(&self) -> usize {
        self.host.len().max(self.capacity as usize)
    }

    /// Is the length of this memory region 0 bytes?
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Convert a virtual machine address into a host slice.
    ///
    /// The returned slice will have exactly `len` bytes. If the provided `vm_addr` does not
    /// correlate to a valid subslice of this region, a `None` will be returned.
    #[inline]
    pub(crate) fn vm_to_host_buffer(&self, vm_addr: u64, len: u64) -> Option<HostBuffer> {
        // This can happen if a region starts at an offset from the base region
        // address, as `AlignedMemoryMapping::find_region` selects a region by
        // the upper bits of `vm_addr` alone.
        if vm_addr < self.vm_addr {
            return None;
        }

        let begin_offset = vm_addr.saturating_sub(self.vm_addr);
        // On 64-bit hosts, the byte bound also proves that adding one cannot overflow.
        if cfg!(target_pointer_width = "64") && len == 1 {
            return if begin_offset < self.host.len() as u64 {
                self.host
                    .get(begin_offset as usize..begin_offset.saturating_add(1) as usize)
            } else {
                None
            };
        }
        if let Some(end_offset) = begin_offset.checked_add(len) {
            return self.host.get(begin_offset as usize..end_offset as usize);
        }
        None
    }

    fn raise_committed_len(&mut self, committed_len: usize) {
        let committed_len = committed_len.min(self.len()).max(self.host.len());
        self.host = self.host.with_len(committed_len);
    }
}

impl fmt::Debug for MemoryRegion {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let vm_addr = self.vm_addr_range();
        let (host_addr, len, writable) = match self.host {
            HostBuffer::Immutable(p) => (p.addr() as u64, p.len() as u64, false),
            HostBuffer::Mutable(p) => (p.addr() as u64, p.len() as u64, true),
        };
        write!(
            f,
            "host_addr: {:#x?}-{:#x?}, vm_addr: {:#x?}-{:#x?}, len: {}, writable: {}, payload {:?}",
            host_addr,
            host_addr.saturating_add(len),
            vm_addr.start,
            vm_addr.end,
            len,
            writable,
            self.access_violation_handler_payload,
        )
    }
}

impl std::cmp::PartialOrd for MemoryRegion {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl std::cmp::Ord for MemoryRegion {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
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

impl std::fmt::Display for AccessType {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str(match self {
            Self::Load => "reading",
            Self::Store => "writing",
        })
    }
}

/// Memory mapping based on eytzinger search.
pub struct UnalignedMemoryMapping {
    /// Common parts
    regions: Box<[MemoryRegion]>,
    /// Regions vm_addr fields in Eytzinger order
    region_addresses: Box<[u64]>,
    /// Converts the Eytzinger order back to the original order
    region_index_lookup: Box<[usize]>,
    /// Cache of the last `MappingCache::SIZE` vm_addr => region_index lookups
    cache: UnsafeCell<MappingCache>,
}

impl fmt::Debug for UnalignedMemoryMapping {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("UnalignedMemoryMapping")
            .field("regions", &self.regions)
            .field("cache", &self.cache)
            .finish()
    }
}

impl UnalignedMemoryMapping {
    fn construct_eytzinger_order(&mut self, mut in_index: usize, out_index: usize) -> usize {
        if out_index >= self.regions.len() {
            return in_index;
        }
        in_index =
            self.construct_eytzinger_order(in_index, out_index.saturating_mul(2).saturating_add(1));
        self.region_addresses[out_index] = self.regions[in_index].vm_addr;
        self.region_index_lookup[out_index] = in_index;
        self.construct_eytzinger_order(
            in_index.saturating_add(1),
            out_index.saturating_mul(2).saturating_add(2),
        )
    }

    /// Create an uninitialized UnalignedMapping
    ///
    /// # Safety
    ///
    /// Refer to [`MemoryMapping::new_uninitialized`].
    pub unsafe fn new_uninitialized(regions: Vec<MemoryRegion>) -> Self {
        let number_of_regions = regions.len();
        Self {
            regions: regions.into_boxed_slice(),
            region_addresses: vec![0; number_of_regions].into_boxed_slice(),
            region_index_lookup: vec![0; number_of_regions].into_boxed_slice(),
            cache: UnsafeCell::new(MappingCache::new()),
        }
    }

    /// Creates a new MemoryMapping structure from the given regions
    ///
    /// # Safety
    ///
    /// Refer to [`MemoryMapping::new_uninitialized`].
    pub unsafe fn new(regions: Vec<MemoryRegion>) -> Result<Self, EbpfError> {
        let mut mapping = Self::new_uninitialized(regions);
        mapping.initialize()?;
        Ok(mapping)
    }

    /// Initialize the memory mapping
    pub fn initialize(&mut self) -> Result<(), EbpfError> {
        self.cache.get_mut().flush();
        self.regions.sort();
        let number_of_regions = self.regions.len();
        for index in 1..number_of_regions {
            let first = &self.regions[index.saturating_sub(1)];
            let second = &self.regions[index];
            if first.vm_addr_range().end > second.vm_addr {
                return Err(EbpfError::InvalidMemoryRegion(index));
            }
        }

        self.construct_eytzinger_order(0, 0);
        Ok(())
    }

    /// Returns the `MemoryRegion` which may contain the given address.
    #[allow(clippy::arithmetic_side_effects)]
    #[inline(always)]
    pub fn find_region(&self, vm_addr: u64) -> Option<(usize, &MemoryRegion)> {
        // Safety:
        // &mut references to the mapping cache are only created internally from methods that do not
        // invoke each other. UnalignedMemoryMapping is !Sync, so the cache reference below is
        // guaranteed to be unique.
        let cache = unsafe { &mut *self.cache.get() };
        if let Some(index) = cache.find(vm_addr) {
            // Safety:
            // Cached index, we validated it before caching it. See the corresponding safety section
            // in the miss branch.
            Some((index, unsafe { self.regions.get_unchecked(index) }))
        } else {
            let mut index = 1;
            while index <= self.region_addresses.len() {
                // Safety:
                // we start the search at index=1 and in the loop condition check
                // for index <= len, so bound checks can be avoided
                index = (index << 1)
                    + unsafe { *self.region_addresses.get_unchecked(index - 1) <= vm_addr }
                        as usize;
            }
            index >>= index.trailing_zeros() + 1;
            if index == 0 {
                return None;
            }
            // Safety:
            // we check for index==0 above, and by construction if we get here index
            // must be contained in region
            index = unsafe { *self.region_index_lookup.get_unchecked(index - 1) };
            let region = unsafe { self.regions.get_unchecked(index) };
            // The committed prefix only grows, so the cached range stays valid.
            cache.insert(region.committed_vm_addr_range(), index);
            Some((index, region))
        }
    }

    /// Replaces the `MemoryRegion` at the given index
    ///
    /// # Safety
    ///
    /// Refer to [`MemoryMapping::new_uninitialized`].
    #[inline(always)]
    pub unsafe fn replace_region(
        &mut self,
        index: usize,
        region: MemoryRegion,
    ) -> Result<(), EbpfError> {
        self.regions[index] = region;
        self.cache.get_mut().flush();
        Ok(())
    }
}

/// Memory mapping that uses the upper half of an address to identify the
/// underlying memory region.
#[derive(Debug)]
pub struct AlignedMemoryMapping {
    regions: Vec<MemoryRegion>,
    virtual_address_bits: u32,
}

impl AlignedMemoryMapping {
    /// Creates a new initialized MemoryMapping structure from the given regions
    ///
    /// # Safety
    ///
    /// Refer to [`MemoryMapping::new_uninitialized`].
    pub unsafe fn new(regions: Vec<MemoryRegion>, region_size: usize) -> Result<Self, EbpfError> {
        let mut mapping = Self::new_uninitialized(regions, region_size);
        mapping.initialize()?;
        Ok(mapping)
    }

    /// Create an uninitialized MemoryMapping
    ///
    /// # Safety
    ///
    /// Refer to [`MemoryMapping::new_uninitialized`].
    pub unsafe fn new_uninitialized(regions: Vec<MemoryRegion>, region_size: usize) -> Self {
        debug_assert!(region_size.is_multiple_of(2));
        let virtual_address_bits = region_size.trailing_zeros();
        Self {
            regions,
            virtual_address_bits,
        }
    }

    /// Initialize the memory mapping by sorting its regions and filling gaps
    pub fn initialize(&mut self) -> Result<(), EbpfError> {
        static EMPTY_SLICE: &[u8] = &[];
        self.regions.sort();
        let mut expected_region_index = 0;
        while expected_region_index < self.regions.len() {
            let actual_region_index = self
                .regions
                .get(expected_region_index)
                .unwrap()
                .vm_addr
                .checked_shr(self.virtual_address_bits)
                .unwrap_or(0) as usize;
            if actual_region_index > expected_region_index {
                self.regions.insert(
                    expected_region_index,
                    MemoryRegion::new(
                        &raw const *EMPTY_SLICE,
                        (expected_region_index as u64)
                            .checked_shl(self.virtual_address_bits)
                            .unwrap_or(u64::MAX),
                    ),
                );
            } else if actual_region_index < expected_region_index {
                return Err(EbpfError::InvalidMemoryRegion(actual_region_index));
            }
            expected_region_index = expected_region_index.saturating_add(1);
        }

        Ok(())
    }

    /// Returns the `MemoryRegion` which may contain the given address.
    #[inline(always)]
    pub fn find_region(&self, vm_addr: u64) -> Option<(usize, &MemoryRegion)> {
        let index = vm_addr.wrapping_shr(self.virtual_address_bits) as usize;
        if index < self.regions.len() {
            // Safety: bounds check above
            let region = unsafe { self.regions.get_unchecked(index) };
            return Some((index, region));
        }
        None
    }

    /// Replaces the `MemoryRegion` at the given index
    ///
    /// # Safety
    ///
    /// Refer to [`MemoryMapping::new_uninitialized`].
    #[inline(always)]
    pub unsafe fn replace_region(
        &mut self,
        index: usize,
        region: MemoryRegion,
    ) -> Result<(), EbpfError> {
        let begin_index = region
            .vm_addr
            .checked_shr(self.virtual_address_bits)
            .unwrap_or(0) as usize;
        let end_index = region
            .vm_addr
            .saturating_add((region.len() as u64).saturating_sub(1))
            .checked_shr(self.virtual_address_bits)
            .unwrap_or(0) as usize;
        if begin_index != index || end_index != index {
            return Err(EbpfError::InvalidMemoryRegion(index));
        }
        self.regions[index] = region;
        Ok(())
    }
}

/// Common parts of [UnalignedMemoryMapping] and [AlignedMemoryMapping]
pub struct MemoryMapping {
    /// Access violation handler
    access_violation_handler: AccessViolationHandler,
    max_call_depth: i64,
    stack_frame_size: i64,
    /// Executable sbpf_version
    sbpf_version: SBPFVersion,
    initialized: bool,
    ty: MemoryMappingType,
    commits: [PendingCommit; MAX_GROWABLE_REGIONS],
}

impl fmt::Debug for MemoryMapping {
    fn fmt(&self, f: &mut Formatter<'_>) -> fmt::Result {
        f.debug_struct("MemoryMapping")
            .field("max_call_depth", &self.max_call_depth)
            .field("stack_frame_size", &self.stack_frame_size)
            .field("sbpf_version", &self.sbpf_version)
            .field("ty", &self.ty)
            .finish()
    }
}

/// Maps virtual memory to host memory.
#[derive(Debug)]
pub enum MemoryMappingType {
    /// Aligned memory mapping which uses the upper half of an address to
    /// identify the underlying memory region.
    Aligned(AlignedMemoryMapping),
    /// Memory mapping that allows mapping unaligned memory regions.
    Unaligned(UnalignedMemoryMapping),
}

impl MemoryMapping {
    /// Creates a new memory mapping.
    ///
    /// Uses aligned or unaligned memory mapping depending on the value of
    /// `config.aligned_memory_mapping=true`.
    ///
    /// # Safety
    ///
    /// In addition to the requirements of [`MemoryMapping::new_uninitialized`], the provided
    /// `access_violation_handler` must return with its [`MemoryRegion`] unmodified, or initialized
    /// to another equally correct [`MemoryRegion`] as described in the safety invariants for
    /// `new_uninitialized`.
    pub unsafe fn new_with_access_violation_handler(
        regions: Vec<MemoryRegion>,
        config: &Config,
        sbpf_version: SBPFVersion,
        access_violation_handler: AccessViolationHandler,
    ) -> Result<Self, EbpfError> {
        let mut mapping =
            Self::new_uninitialized(regions, config, sbpf_version, access_violation_handler);
        mapping.initialize()?;
        Ok(mapping)
    }

    /// Creates an unitialized memory mapping
    ///
    /// # Safety
    ///
    /// The memory pointed to by the [`MemoryRegion`]s must point to a valid object live for the
    /// duration of this `MemoryMapping`.
    ///
    /// For `MemoryRegion`s marked writable, the memory pointed to by the memory region must accept
    /// arbitrary bytes being overwritten without it resulting in unsoundness (due to e.g. broken
    /// internal type invariants.)
    pub unsafe fn new_uninitialized(
        regions: Vec<MemoryRegion>,
        config: &Config,
        sbpf_version: SBPFVersion,
        access_violation_handler: AccessViolationHandler,
    ) -> Self {
        let ty = if sbpf_version >= SBPFVersion::V4 || config.aligned_memory_mapping {
            MemoryMappingType::Aligned(AlignedMemoryMapping::new_uninitialized(
                regions,
                config.aligned_region_size,
            ))
        } else {
            debug_assert!(
                sbpf_version <= SBPFVersion::V3,
                "SBPFv4 and later versions do not support unaligned memory"
            );
            MemoryMappingType::Unaligned(UnalignedMemoryMapping::new_uninitialized(regions))
        };

        Self {
            access_violation_handler: Box::new(access_violation_handler),
            max_call_depth: config.max_call_depth as i64,
            stack_frame_size: config.stack_frame_size as i64,
            sbpf_version,
            initialized: false,
            ty,
            commits: Default::default(),
        }
    }

    /// Creates a new memory mapping for tests and benches.
    ///
    /// `access_violation_handler` defaults to a function which always returns an error.
    ///
    /// # Safety
    ///
    /// Refer to [`MemoryMapping::new_uninitialized`].
    pub unsafe fn new(
        regions: Vec<MemoryRegion>,
        config: &Config,
        sbpf_version: SBPFVersion,
    ) -> Result<Self, EbpfError> {
        Self::new_with_access_violation_handler(
            regions,
            config,
            sbpf_version,
            Box::new(default_access_violation_handler),
        )
    }

    /// Map virtual memory to host memory.
    #[inline(always)]
    pub fn map(
        &self,
        access_type: AccessType,
        vm_addr: u64,
        len: u64,
    ) -> StableResult<HostBuffer, EbpfError> {
        match self.map_fast(access_type, vm_addr, len) {
            Some(host_buffer) => StableResult::Ok(host_buffer),
            None => self.map_after_miss(access_type, vm_addr, len),
        }
    }

    #[cold]
    fn map_after_miss(
        &self,
        access_type: AccessType,
        vm_addr: u64,
        len: u64,
    ) -> StableResult<HostBuffer, EbpfError> {
        match self.map_growing(access_type, vm_addr, len) {
            Some(host_buffer) => StableResult::Ok(host_buffer),
            None => StableResult::Err(self.map_error(access_type, vm_addr, len)),
        }
    }

    /// The error for why previous [`MemoryMapping::map_fast`] call returned `None` with the
    /// provided arguments.
    #[cold]
    fn map_error(&self, access_type: AccessType, vm_addr: u64, len: u64) -> EbpfError {
        let region = self.find_region(vm_addr).map(|(_index, region)| region);
        self.generate_access_violation_for(region, access_type, vm_addr, len)
    }

    fn map_growing(&self, access_type: AccessType, vm_addr: u64, len: u64) -> Option<HostBuffer> {
        let (index, region) = self.find_region(vm_addr)?;
        let commit = self.pending_commit(index)?;
        if access_type == AccessType::Store && !region.host.is_mutable() {
            return None;
        }
        let begin_offset = vm_addr.checked_sub(region.vm_addr)?;
        let end_offset = begin_offset.checked_add(len)?;
        let capacity = region.len() as u64;
        if end_offset > capacity {
            return None;
        }
        if len != 0 {
            commit.raise(end_offset.next_multiple_of(COMMIT_STEP).min(capacity) as u32);
        }
        region
            .host_buffer()
            .get(begin_offset as usize..end_offset as usize)
    }

    fn pending_commit(&self, region_index: usize) -> Option<&PendingCommit> {
        self.commits
            .iter()
            .find(|commit| commit.region_index == Some(region_index as u32))
    }

    fn grow(&mut self, access_type: AccessType, vm_addr: u64, len: u64) -> Option<HostBuffer> {
        let host_buffer = self.map_growing(access_type, vm_addr, len);
        self.apply_pending_commits();
        host_buffer
    }

    fn apply_pending_commits(&mut self) {
        let regions = match &mut self.ty {
            MemoryMappingType::Aligned(inner) => &mut inner.regions[..],
            MemoryMappingType::Unaligned(inner) => &mut inner.regions[..],
        };
        for commit in &self.commits {
            if let Some(region) = commit
                .region_index
                .and_then(|index| regions.get_mut(index as usize))
            {
                region.raise_committed_len(commit.len.take() as usize);
            }
        }
    }

    fn track_growable_regions(&mut self) -> Result<(), EbpfError> {
        let mut growable = self
            .get_regions()
            .iter()
            .enumerate()
            .filter(|(_, region)| region.is_growable())
            .map(|(index, _)| index);
        let commits = array::from_fn(|_| PendingCommit {
            region_index: growable.next().map(|index| index as u32),
            ..Default::default()
        });
        if let Some(index) = growable.next() {
            return Err(EbpfError::InvalidMemoryRegion(index));
        }
        self.commits = commits;
        Ok(())
    }

    /// Same as [`MemoryMapping::map`], with simpler ABI.
    #[inline(always)]
    fn map_fast(&self, access_type: AccessType, vm_addr: u64, len: u64) -> Option<HostBuffer> {
        debug_assert!(self.initialized);
        match self.find_region(vm_addr).map(|(_index, region)| region) {
            Some(region) if region.host.is_mutable() || access_type != AccessType::Store => {
                region.vm_to_host_buffer(vm_addr, len)
            }
            _ => None,
        }
    }

    /// Loads `size_of::<T>()` bytes at the given guest address without invoking the
    /// access_violation_handler.
    ///
    /// Returns `None` if the access is not allowed. [`Self::load_second_attempt`] may still succeed
    /// and will return an appropriate error for the guest.
    #[inline]
    pub fn load_first_attempt<T: Pod + Into<u64>>(&mut self, vm_addr: u64) -> Option<u64> {
        let len = mem::size_of::<T>() as u64;
        debug_assert!(len <= mem::size_of::<u64>() as u64);
        let buf = self.map_fast(AccessType::Load, vm_addr, len)?;
        Some(unsafe { ptr::read_unaligned::<T>(buf.ptr().cast()) }.into())
    }

    /// Stores `value` at the given guest address without invoking the access_violation_handler.
    ///
    /// Returns `true` if store succeeded. [`Self::store_second_attempt`] may still succeed even if
    /// `false` is returned.
    #[inline]
    pub fn store_first_attempt<T: Pod>(&mut self, value: T, vm_addr: u64) -> bool {
        let len = mem::size_of::<T>() as u64;
        debug_assert!(len <= mem::size_of::<u64>() as u64);
        let Some(buf) = self.map_fast(AccessType::Store, vm_addr, len) else {
            return false;
        };
        unsafe { ptr::write_unaligned::<T>(buf.ptr_mut().cast(), value) };
        true
    }

    /// Invokes access_violation_handler then loads `size_of::<T>()` bytes at the given guest address.
    #[cold]
    #[inline(never)]
    pub fn load_second_attempt<T: Pod + Into<u64>, C: ContextObject>(
        &mut self,
        vm_addr: u64,
        mut vm: EncryptedHostAddressToEbpfVm<C>,
    ) {
        unsafe {
            // SAFETY: Sound under the stacked lifetimes model – we've only one `VmAddress`.
            vm.with_vm(|vm| {
                let len = mem::size_of::<T>() as u64;
                debug_assert!(len <= mem::size_of::<u64>() as u64);
                debug_assert!(self.initialized);
                vm.program_result = match invoke_access_violation_handler_then_map(
                    vm.context(),
                    AccessType::Load,
                    vm_addr,
                    len,
                ) {
                    StableResult::Err(e) => ProgramResult::Err(e),
                    StableResult::Ok(buf) => {
                        ProgramResult::Ok(ptr::read_unaligned::<T>(buf.ptr().cast()).into())
                    }
                };
            })
        }
    }

    /// Invokes access_violation_handler then stores `value` at the given guest address.
    #[cold]
    #[inline(never)]
    pub fn store_second_attempt<T: Pod, C: ContextObject>(
        &mut self,
        value: T,
        vm_addr: u64,
        mut vm: EncryptedHostAddressToEbpfVm<C>,
    ) {
        unsafe {
            // SAFETY: Sound under the stacked lifetimes model – we've only one `VmAddress`.
            vm.with_vm(|vm| {
                let len = mem::size_of::<T>() as u64;
                debug_assert!(len <= mem::size_of::<u64>() as u64);
                debug_assert!(self.initialized);
                vm.program_result = match invoke_access_violation_handler_then_map(
                    vm.context(),
                    AccessType::Store,
                    vm_addr,
                    len,
                ) {
                    StableResult::Err(e) => ProgramResult::Err(e),
                    StableResult::Ok(buf) => {
                        ptr::write_unaligned::<T>(buf.ptr_mut().cast(), value);
                        StableResult::Ok(0)
                    }
                };
            })
        }
    }

    /// Returns the `MemoryRegion` which may contain the given address.
    #[inline(always)]
    pub fn find_region(&self, vm_addr: u64) -> Option<(usize, &MemoryRegion)> {
        debug_assert!(self.initialized);
        match &self.ty {
            MemoryMappingType::Aligned(inner) => inner.find_region(vm_addr),
            MemoryMappingType::Unaligned(inner) => inner.find_region(vm_addr),
        }
    }

    /// Returns the committed length of the region containing `vm_addr`, see
    /// [`MemoryRegion::new_growable`]. Equals the region length for other regions.
    pub fn committed_len(&self, vm_addr: u64) -> Option<usize> {
        let (index, region) = self.find_region(vm_addr)?;
        region.vm_addr_range().contains(&vm_addr).then(|| {
            let pending = self.pending_commit(index);
            let pending_len = pending.map_or(0, |commit| commit.len.get() as usize);
            region.host.len().max(pending_len)
        })
    }

    /// Returns the `MemoryRegion`s in this mapping.
    #[inline(always)]
    pub fn get_regions(&self) -> &[MemoryRegion] {
        match &self.ty {
            MemoryMappingType::Aligned(inner) => &inner.regions,
            MemoryMappingType::Unaligned(inner) => &inner.regions,
        }
    }

    /// Returns the [`MemoryRegion`]s as mutable.
    ///
    /// Modifying the regions might break the initialization constraints, so this function
    /// uninitializes the mapping. The memory mappings must be initialized
    /// again with [`Self::initialize`] before further use.
    pub fn get_regions_mut(&mut self) -> &mut [MemoryRegion] {
        self.initialized = false;
        self.apply_pending_commits();

        let regions = match &mut self.ty {
            MemoryMappingType::Aligned(inner) => inner.regions.as_mut_slice(),
            MemoryMappingType::Unaligned(inner) => &mut inner.regions,
        };

        regions
    }

    /// Replaces the `MemoryRegion` at the given index
    ///
    /// # Safety
    ///
    /// Refer to [`MemoryMapping::new_uninitialized`].
    #[inline(always)]
    pub unsafe fn replace_region(
        &mut self,
        index: usize,
        mut region: MemoryRegion,
    ) -> Result<(), EbpfError> {
        debug_assert!(self.initialized);
        self.apply_pending_commits();
        let regions = self.get_regions();
        let next_region_start = regions
            .get(index.saturating_add(1))
            .map_or(u64::MAX, |next_region| next_region.vm_addr);
        if index >= regions.len()
            || regions[index].vm_addr != region.vm_addr
            || region.vm_addr_range().end > next_region_start
            || (region.is_growable() && !regions[index].is_growable())
        {
            return Err(EbpfError::InvalidMemoryRegion(index));
        }
        region.raise_committed_len(regions[index].host.len());
        match &mut self.ty {
            MemoryMappingType::Aligned(inner) => inner.replace_region(index, region),
            MemoryMappingType::Unaligned(inner) => inner.replace_region(index, region),
        }?;
        self.track_growable_regions()
    }

    /// Initialize the MemoryMapping
    pub fn initialize(&mut self) -> Result<(), EbpfError> {
        self.apply_pending_commits();
        let result = match &mut self.ty {
            MemoryMappingType::Aligned(inner) => inner.initialize(),
            MemoryMappingType::Unaligned(inner) => inner.initialize(),
        }
        .and(self.track_growable_regions());
        self.initialized = result.is_ok();
        result
    }

    #[cold]
    #[inline(never)]
    fn generate_access_violation_for(
        &self,
        region: Option<&MemoryRegion>,
        access_type: AccessType,
        vm_addr: u64,
        len: u64,
    ) -> EbpfError {
        let stack_frame = (vm_addr as i64)
            .saturating_sub(ebpf::MM_STACK_START as i64)
            .checked_div(self.stack_frame_size)
            .unwrap_or(0);
        if !self.sbpf_version.manual_stack_frame_bump()
            && (-1..self.max_call_depth.saturating_add(1)).contains(&stack_frame)
        {
            EbpfError::StackAccessViolation(access_type, vm_addr, len, stack_frame)
        } else {
            let region_name = match vm_addr & (!ebpf::MM_BYTECODE_START.saturating_sub(1)) {
                _ if region.map(|r| r.vm_addr_range().contains(&vm_addr)) != Some(true) => {
                    "unallocated"
                }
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
    len: u64,
) -> StableResult<HostBuffer, EbpfError> {
    let memory_mapping = unsafe { context_object.active_mapping_ptr().as_mut() };
    if let Some(host_buffer) = memory_mapping.grow(access_type, vm_addr, len) {
        return StableResult::Ok(host_buffer);
    }
    let regions = memory_mapping.get_regions();
    let Some((region_index, region)) = memory_mapping.find_region(vm_addr) else {
        debug_assert!(memory_mapping.find_region(vm_addr).is_none());
        return StableResult::Err(memory_mapping.generate_access_violation_for(
            None,
            access_type,
            vm_addr,
            len,
        ));
    };
    let mut region = region.clone();
    let max_len = regions
        .get(region_index.saturating_add(1))
        .map_or(u64::MAX, |next_region| next_region.vm_addr)
        .saturating_sub(region.vm_addr);
    (memory_mapping.access_violation_handler)(
        context_object,
        &mut region,
        max_len,
        access_type,
        vm_addr,
        len,
    );
    let memory_mapping = unsafe { context_object.active_mapping_ptr().as_mut() };
    if region.host_buffer().is_mutable() || access_type != AccessType::Store {
        if let Some(host_buffer) = region.vm_to_host_buffer(vm_addr, len) {
            if let Err(err) = unsafe { memory_mapping.replace_region(region_index, region) } {
                return StableResult::Err(err);
            }
            return StableResult::Ok(host_buffer);
        }
    }
    // The handler did not change the region in the mapping, so the original one still applies.
    let region = memory_mapping.get_regions().get(region_index);
    StableResult::Err(memory_mapping.generate_access_violation_for(
        region,
        access_type,
        vm_addr,
        len,
    ))
}

/// Map virtual memory to host memory and potentially call the [AccessViolationHandler].
///
/// This requires the [MemoryMapping] to be mutable and
/// can cause previously translated addresses to become invalid.
pub fn map_with_access_violation_handler<C: ContextObject>(
    context_object: &mut C,
    access_type: AccessType,
    vm_addr: u64,
    len: u64,
) -> StableResult<HostBuffer, EbpfError> {
    let memory_mapping = unsafe { context_object.active_mapping_ptr().as_mut() };
    if let Some(host_buffer) = memory_mapping.map_fast(access_type, vm_addr, len) {
        return StableResult::Ok(host_buffer);
    }
    // The slow path is out of line, so that the code in there doesn't make the callers of the
    // fast path save and restore registers they otherwise do not need to. Note, that a single
    // call site for the cold path matters. Split it up and LLVM merges their results with the
    // fast path's through the stack.
    invoke_access_violation_handler_then_map(context_object, access_type, vm_addr, len)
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
            // Safety:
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
        // Safety:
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
    use crate::{
        assert_error, ebpf::MM_REGION_SIZE, program::BuiltinProgram, test_utils::TestContextObject,
        vm::EbpfVm,
    };
    use std::{cell::RefCell, rc::Rc};

    use super::*;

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
        for aligned_memory_mapping in [false, true] {
            let config = Config {
                aligned_memory_mapping,
                ..Config::default()
            };
            let m = unsafe { MemoryMapping::new(vec![], &config, SBPFVersion::V3) }.unwrap();
            assert_error!(
                m.map(AccessType::Load, ebpf::MM_REGION_SIZE, 8),
                "AccessViolation"
            );
        }
    }

    #[test]
    fn test_region_byte_bounds() {
        let mem = [0u8; 8];
        let region = MemoryRegion::new(&raw const mem[..], 0);
        assert_eq!(
            region.vm_to_host_buffer(0, 1),
            Some(HostBuffer::Immutable(&raw const mem[..1]))
        );
        assert_eq!(
            region.vm_to_host_buffer(7, 1),
            Some(HostBuffer::Immutable(&raw const mem[7..]))
        );
        assert_eq!(region.vm_to_host_buffer(8, 1), None);
        assert!(region.vm_to_host_buffer(8, 0).unwrap().is_empty());
        assert_eq!(region.vm_to_host_buffer(7, 2), None);
        assert_eq!(region.vm_to_host_buffer(u64::MAX, 1), None);
        assert_eq!(region.vm_to_host_buffer(u64::MAX - 1, 1), None);
        assert_eq!(region.vm_to_host_buffer(1, u64::MAX), None);

        let empty = MemoryRegion::new_empty(0);
        assert_eq!(empty.vm_to_host_buffer(0, 1), None);
        assert!(empty.vm_to_host_buffer(0, 0).unwrap().is_empty());

        let region = MemoryRegion::new(&raw const mem[..], u64::MAX - 7);
        assert_eq!(
            region.vm_to_host_buffer(u64::MAX, 1),
            Some(HostBuffer::Immutable(&raw const mem[7..]))
        );
        assert_eq!(region.vm_to_host_buffer(u64::MAX - 8, 1), None);
    }

    #[test]
    fn test_unaligned_map_overlap() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };
        let mem1 = [1, 2, 3, 4];
        let mem2 = [5, 6];
        assert_error!(
            unsafe {
                MemoryMapping::new(
                    vec![
                        MemoryRegion::new(&raw const mem1, ebpf::MM_REGION_SIZE),
                        MemoryRegion::new(
                            &raw const mem2,
                            ebpf::MM_REGION_SIZE + mem1.len() as u64 - 1,
                        ),
                    ],
                    &config,
                    SBPFVersion::V3,
                )
            },
            "InvalidMemoryRegion(1)"
        );
        assert!(unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw const mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE + mem1.len() as u64),
                ],
                &config,
                SBPFVersion::V3,
            )
        }
        .is_ok());
    }

    #[test]
    fn test_unaligned_map() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };
        let mut mem1 = [11];
        let mem2 = [22, 22];
        let mem3 = [33];
        let mem4 = [44, 44];
        let m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw mut mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE + mem1.len() as u64),
                    MemoryRegion::new(
                        &raw const mem3,
                        ebpf::MM_REGION_SIZE + (mem1.len() + mem2.len()) as u64,
                    ),
                    MemoryRegion::new(
                        &raw const mem4,
                        ebpf::MM_REGION_SIZE + (mem1.len() + mem2.len() + mem3.len()) as u64,
                    ),
                ],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };

        assert_eq!(
            m.map(AccessType::Load, ebpf::MM_REGION_SIZE, 1)
                .unwrap()
                .ptr()
                .addr(),
            mem1.as_ptr().addr()
        );

        assert_eq!(
            m.map(AccessType::Store, ebpf::MM_REGION_SIZE, 1)
                .unwrap()
                .ptr()
                .addr(),
            mem1.as_ptr().addr()
        );

        assert_error!(
            m.map(AccessType::Load, ebpf::MM_REGION_SIZE, 2),
            "AccessViolation"
        );

        assert_eq!(
            m.map(
                AccessType::Load,
                ebpf::MM_REGION_SIZE + mem1.len() as u64,
                1,
            )
            .unwrap()
            .ptr()
            .addr(),
            mem2.as_ptr().addr()
        );

        assert_eq!(
            m.map(
                AccessType::Load,
                ebpf::MM_REGION_SIZE + (mem1.len() + mem2.len()) as u64,
                1,
            )
            .unwrap()
            .ptr()
            .addr(),
            mem3.as_ptr().addr()
        );

        assert_eq!(
            m.map(
                AccessType::Load,
                ebpf::MM_REGION_SIZE + (mem1.len() + mem2.len() + mem3.len()) as u64,
                1,
            )
            .unwrap()
            .ptr()
            .addr(),
            mem4.as_ptr().addr()
        );

        assert_error!(
            m.map(
                AccessType::Load,
                ebpf::MM_REGION_SIZE + (mem1.len() + mem2.len() + mem3.len() + mem4.len()) as u64,
                1,
            ),
            "AccessViolation"
        );
    }

    #[test]
    fn test_unaligned_region() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };

        let mut mem1 = [0xFF; 4];
        let mem2 = [0xDD; 4];
        let m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw mut mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE + 4),
                ],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };
        assert!(m.find_region(ebpf::MM_REGION_SIZE - 1).is_none());
        assert_eq!(
            HostBuffer::Mutable(&raw mut mem1[..]),
            m.find_region(ebpf::MM_REGION_SIZE).unwrap().1.host,
        );
        assert_eq!(
            HostBuffer::Mutable(&raw mut mem1[..]),
            m.find_region(ebpf::MM_REGION_SIZE + 3).unwrap().1.host,
        );
        assert_eq!(
            HostBuffer::Immutable(&raw const mem2[..]),
            m.find_region(ebpf::MM_REGION_SIZE + 4).unwrap().1.host,
        );
        assert_eq!(
            HostBuffer::Immutable(&raw const mem2[..]),
            m.find_region(ebpf::MM_REGION_SIZE + 7).unwrap().1.host,
        );
        assert!(m.find_region(ebpf::MM_REGION_SIZE + 8).is_some());
    }

    #[test]
    fn test_aligned_region() {
        let config = Config {
            aligned_memory_mapping: true,
            ..Config::default()
        };

        let mut mem1 = [0xFF; 4];
        let mem2 = [0xDD; 4];
        let m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw mut mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE * 2),
                ],
                &config,
                SBPFVersion::V4,
            )
            .unwrap()
        };
        assert_eq!(m.find_region(ebpf::MM_REGION_SIZE - 1).unwrap().1.len(), 0);
        assert_eq!(
            HostBuffer::Mutable(&raw mut mem1[..]),
            m.find_region(ebpf::MM_REGION_SIZE).unwrap().1.host,
        );
        assert_eq!(
            HostBuffer::Mutable(&raw mut mem1[..]),
            m.find_region(ebpf::MM_REGION_SIZE + 3).unwrap().1.host,
        );
        assert!(m.find_region(ebpf::MM_REGION_SIZE + 4).is_some());
        assert_eq!(
            HostBuffer::Immutable(&raw const mem2[..]),
            m.find_region(ebpf::MM_REGION_SIZE * 2).unwrap().1.host,
        );
        assert_eq!(
            HostBuffer::Immutable(&raw const mem2[..]),
            m.find_region(ebpf::MM_REGION_SIZE * 2 + 3).unwrap().1.host,
        );
        assert!(m.find_region(ebpf::MM_REGION_SIZE * 3 + 4).is_none());
    }

    #[test]
    fn test_unaligned_map_load() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };
        let mem1 = [0x11, 0x22];
        let mem2 = [0x33];
        let mut m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw const mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE + mem1.len() as u64),
                ],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };

        assert_eq!(
            m.load_first_attempt::<u16>(ebpf::MM_REGION_SIZE).unwrap(),
            0x2211
        );
        assert_eq!(m.load_first_attempt::<u32>(ebpf::MM_REGION_SIZE), None);
        assert_eq!(m.load_first_attempt::<u32>(ebpf::MM_REGION_SIZE + 4), None);
    }

    #[test]
    fn test_unaligned_map_store() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };
        let mut mem1 = [0xff, 0xff];
        let mut mem2 = [0xff];
        let mut m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw mut mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw mut mem2, ebpf::MM_REGION_SIZE + mem1.len() as u64),
                ],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };

        assert!(m.store_first_attempt(0x1122u16, ebpf::MM_REGION_SIZE));
        assert_eq!(
            m.load_first_attempt::<u16>(ebpf::MM_REGION_SIZE).unwrap(),
            0x1122
        );

        assert!(!m.store_first_attempt(0x33445566u32, ebpf::MM_REGION_SIZE));
    }

    #[test]
    fn test_unaligned_map_store_out_of_bounds() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };

        let mut mem1 = [0xFF];
        let mut m = unsafe {
            MemoryMapping::new(
                vec![MemoryRegion::new(&raw mut mem1, ebpf::MM_REGION_SIZE)],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };
        assert!(m.store_first_attempt(0x11u8, ebpf::MM_REGION_SIZE));
        assert!(!m.store_first_attempt(0x11u8, ebpf::MM_REGION_SIZE - 1));
        assert!(!m.store_first_attempt(0x11u8, ebpf::MM_REGION_SIZE + 1));
        // this gets us line coverage for the case where we're completely
        // outside the address space (the case above is just on the edge)
        assert!(!m.store_first_attempt(0x11u8, ebpf::MM_REGION_SIZE + 2));

        let mut mem1 = [0xFF; 4];
        let mut mem2 = [0xDD; 4];
        let mut m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw mut mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw mut mem2, ebpf::MM_REGION_SIZE + 4),
                ],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };
        assert!(!m.store_first_attempt(0x1122334455667788u64, ebpf::MM_REGION_SIZE));
    }

    #[test]
    fn test_unaligned_map_load_out_of_bounds() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };

        let mem1 = [0xff];
        let mut m = unsafe {
            MemoryMapping::new(
                vec![MemoryRegion::new(&raw const mem1, ebpf::MM_REGION_SIZE)],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };
        assert_eq!(
            m.load_first_attempt::<u8>(ebpf::MM_REGION_SIZE).unwrap(),
            0xff
        );
        assert_eq!(m.load_first_attempt::<u8>(ebpf::MM_REGION_SIZE - 1), None);
        assert_eq!(m.load_first_attempt::<u8>(ebpf::MM_REGION_SIZE + 1), None);
        assert_eq!(m.load_first_attempt::<u8>(ebpf::MM_REGION_SIZE + 2), None);

        let mem1 = [0xFF; 4];
        let mem2 = [0xDD; 4];
        let mut m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw const mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE + 4),
                ],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };
        assert_eq!(m.load_first_attempt::<u64>(ebpf::MM_REGION_SIZE), None);
    }

    #[test]
    #[should_panic(expected = "AccessViolation")]
    fn test_store_readonly() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };
        let mut mem1 = [0xff, 0xff];
        let mem2 = [0xff, 0xff];
        let m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw mut mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE + mem1.len() as u64),
                ],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };
        m.map(AccessType::Store, ebpf::MM_REGION_SIZE, 4).unwrap();
    }

    #[test]
    fn test_unaligned_map_replace_region() {
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };
        let mem1 = [11];
        let mem2 = [22, 22];
        let mem3 = [33];
        let mut m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw const mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE + mem1.len() as u64),
                ],
                &config,
                SBPFVersion::V3,
            )
            .unwrap()
        };

        assert_eq!(
            m.map(AccessType::Load, ebpf::MM_REGION_SIZE, 1)
                .unwrap()
                .ptr()
                .addr(),
            mem1.as_ptr().addr()
        );

        assert_eq!(
            m.map(
                AccessType::Load,
                ebpf::MM_REGION_SIZE + mem1.len() as u64,
                1,
            )
            .unwrap()
            .ptr()
            .addr(),
            mem2.as_ptr().addr()
        );

        assert_error!(
            unsafe {
                m.replace_region(
                    2,
                    MemoryRegion::new(&raw const mem3, ebpf::MM_REGION_SIZE + mem1.len() as u64),
                )
            },
            "InvalidMemoryRegion(2)"
        );

        let region_index = m
            .get_regions()
            .iter()
            .position(|mem| mem.vm_addr == ebpf::MM_REGION_SIZE + mem1.len() as u64)
            .unwrap();

        // old.vm_addr != new.vm_addr
        assert_error!(
            unsafe {
                m.replace_region(
                    region_index,
                    MemoryRegion::new(
                        &raw const mem3,
                        ebpf::MM_REGION_SIZE + mem1.len() as u64 + 1,
                    ),
                )
            },
            "InvalidMemoryRegion({})",
            region_index
        );

        unsafe {
            m.replace_region(
                region_index,
                MemoryRegion::new(&raw const mem3, ebpf::MM_REGION_SIZE + mem1.len() as u64),
            )
            .unwrap()
        };

        assert_eq!(
            m.map(
                AccessType::Load,
                ebpf::MM_REGION_SIZE + mem1.len() as u64,
                1,
            )
            .unwrap()
            .ptr()
            .addr(),
            mem3.as_ptr().addr()
        );
    }

    #[test]
    fn test_aligned_map_replace_region() {
        let config = Config {
            aligned_memory_mapping: true,
            ..Config::default()
        };
        let mem1 = [11];
        let mem2 = [22, 22];
        let mem3 = [33, 33];
        let mut m = unsafe {
            MemoryMapping::new(
                vec![
                    MemoryRegion::new(&raw const mem1, ebpf::MM_REGION_SIZE),
                    MemoryRegion::new(&raw const mem2, ebpf::MM_REGION_SIZE * 2),
                ],
                &config,
                SBPFVersion::V4,
            )
            .unwrap()
        };

        assert_eq!(
            m.map(AccessType::Load, ebpf::MM_REGION_SIZE * 2, 1)
                .unwrap()
                .ptr()
                .addr(),
            mem2.as_ptr().addr()
        );

        // index > regions.len()
        assert_error!(
            unsafe {
                m.replace_region(
                    3,
                    MemoryRegion::new(&raw const mem3, ebpf::MM_REGION_SIZE * 2),
                )
            },
            "InvalidMemoryRegion(3)"
        );

        // index != addr >> VIRTUAL_ADDRESS_BITS
        assert_error!(
            unsafe {
                m.replace_region(
                    2,
                    MemoryRegion::new(&raw const mem3, ebpf::MM_REGION_SIZE * 3),
                )
            },
            "InvalidMemoryRegion(2)"
        );

        // index + len != addr >> VIRTUAL_ADDRESS_BITS
        assert_error!(
            unsafe {
                m.replace_region(
                    2,
                    MemoryRegion::new(&raw const mem3, ebpf::MM_REGION_SIZE * 3 - 1),
                )
            },
            "InvalidMemoryRegion(2)"
        );

        unsafe {
            m.replace_region(
                2,
                MemoryRegion::new(&raw const mem3, ebpf::MM_REGION_SIZE * 2),
            )
            .unwrap()
        };

        assert_eq!(
            m.map(AccessType::Load, ebpf::MM_REGION_SIZE * 2, 1)
                .unwrap()
                .ptr()
                .addr(),
            mem3.as_ptr().addr()
        );
    }

    #[test]
    fn test_aligned_initialize_variable_region_size() {
        // 128MB and 256MB regions
        for region_size in [1u64 << 27, 1u64 << 28] {
            let mut mem1 = [1u8; 4];
            let mem2 = [2u8; 4];
            let mut mapping = unsafe {
                AlignedMemoryMapping::new_uninitialized(
                    vec![
                        MemoryRegion::new(&raw mut mem1[..], 0),
                        MemoryRegion::new(&raw const mem2[..], region_size * 2),
                    ],
                    region_size as usize,
                )
            };
            assert!(mapping.initialize().is_ok());
            // the gap at slot 1 is filled with an empty region
            assert_eq!(mapping.regions.len(), 3);
            assert_eq!(mapping.regions[1].vm_addr, region_size);
            assert_eq!(mapping.regions[1].len(), 0);
            assert_eq!(
                HostBuffer::Mutable(&raw mut mem1[..]),
                mapping.regions[0].host,
            );
            assert_eq!(
                HostBuffer::Immutable(&raw const mem2[..]),
                mapping.regions[2].host,
            );

            // two regions in the same slot are rejected
            let mut mapping = unsafe {
                AlignedMemoryMapping::new_uninitialized(
                    vec![
                        MemoryRegion::new(&raw mut mem1[..], 0),
                        MemoryRegion::new(&raw const mem2[..], region_size / 2),
                    ],
                    region_size as usize,
                )
            };
            assert_error!(mapping.initialize(), "InvalidMemoryRegion(0)");
        }
    }

    #[test]
    fn test_aligned_find_region_variable_region_size() {
        // 128MB and 256MB regions
        for region_size in [1u64 << 27, 1u64 << 28] {
            let mem1 = [1u8; 4];
            let mem2 = [2u8; 4];
            let mapping = unsafe {
                AlignedMemoryMapping::new(
                    vec![
                        MemoryRegion::new(&raw const mem1[..], 0),
                        MemoryRegion::new(&raw const mem2[..], region_size * 2),
                    ],
                    region_size as usize,
                )
            }
            .unwrap();
            // slot 0
            assert_eq!(
                HostBuffer::Immutable(&raw const mem1[..]),
                mapping.find_region(0).unwrap().1.host,
            );
            assert_eq!(
                HostBuffer::Immutable(&raw const mem1[..]),
                mapping.find_region(region_size - 1).unwrap().1.host,
            );
            // slot 1 is the empty region inserted by initialize()
            assert_eq!(mapping.find_region(region_size).unwrap().0, 1);
            assert_eq!(mapping.find_region(region_size * 2 - 1).unwrap().1.len(), 0);
            // slot 2
            assert_eq!(
                HostBuffer::Immutable(&raw const mem2[..]),
                mapping.find_region(region_size * 2).unwrap().1.host,
            );
            assert_eq!(
                HostBuffer::Immutable(&raw const mem2[..]),
                mapping.find_region(region_size * 3 - 1).unwrap().1.host,
            );
            // beyond the last region
            assert!(mapping.find_region(region_size * 3).is_none());
        }
    }

    #[test]
    fn test_aligned_replace_region_variable_region_size() {
        // 128MB and 256MB regions
        for region_size in [1u64 << 27, 1u64 << 28] {
            let mem1 = [1u8; 4];
            let mem2 = [2u8; 4];
            let mem3 = [3u8; 4];
            let mut mapping = unsafe {
                AlignedMemoryMapping::new(
                    vec![
                        MemoryRegion::new(&raw const mem1[..], 0),
                        MemoryRegion::new(&raw const mem2[..], region_size * 2),
                    ],
                    region_size as usize,
                )
            }
            .unwrap();

            // index != addr >> virtual_address_bits
            assert_error!(
                unsafe { mapping.replace_region(1, MemoryRegion::new(&raw const mem3[..], 0)) },
                "InvalidMemoryRegion(1)"
            );

            // the region spans two slots
            assert_error!(
                unsafe {
                    mapping.replace_region(
                        2,
                        MemoryRegion::new(&raw const mem3[..], region_size * 3 - 2),
                    )
                },
                "InvalidMemoryRegion(2)"
            );

            // a valid replacement within slot 2
            unsafe {
                mapping
                    .replace_region(2, MemoryRegion::new(&raw const mem3[..], region_size * 2))
                    .unwrap()
            };
            assert_eq!(
                HostBuffer::Immutable(&raw const mem3[..]),
                mapping.find_region(region_size * 2).unwrap().1.host,
            );
        }
    }

    #[test]
    fn test_access_violation_handler_map() {
        for aligned_memory_mapping in [true, false] {
            let config = Config {
                aligned_memory_mapping,
                ..Config::default()
            };
            let original = [11, 22];
            let copied = Rc::new(RefCell::new(Vec::new()));
            let mut regions = vec![MemoryRegion::new(&raw const original, ebpf::MM_REGION_SIZE)];
            regions[0].access_violation_handler_payload = Some(0);

            let c = Rc::clone(&copied);
            let mut context_object = TestContextObject::new(0);
            context_object.memory_mapping = unsafe {
                MemoryMapping::new_with_access_violation_handler(
                    regions,
                    &config,
                    SBPFVersion::V3,
                    Box::new(move |_, region, _, _, _, _| {
                        let mut vec = c.borrow_mut();
                        vec.extend_from_slice(&original);
                        region.redirect(&raw mut vec[..]);
                    }),
                )
                .unwrap()
            };

            assert_eq!(
                map_with_access_violation_handler(
                    &mut context_object,
                    AccessType::Load,
                    ebpf::MM_REGION_SIZE,
                    1,
                )
                .unwrap()
                .ptr()
                .addr(),
                original.as_ptr().addr()
            );
            assert_eq!(
                map_with_access_violation_handler(
                    &mut context_object,
                    AccessType::Store,
                    ebpf::MM_REGION_SIZE,
                    1,
                )
                .unwrap()
                .ptr()
                .addr(),
                copied.borrow().as_ptr().addr()
            );
        }
    }

    #[test]
    fn test_access_violation_handler_load_store() {
        for aligned_memory_mapping in [true, false] {
            let config = Config {
                aligned_memory_mapping,
                ..Config::default()
            };
            let loader = std::sync::Arc::new(BuiltinProgram::new_mock());
            let original = [11, 22];
            let copied = Rc::new(RefCell::new(Vec::new()));
            let mut regions = vec![MemoryRegion::new(&raw const original, ebpf::MM_REGION_SIZE)];
            regions[0].access_violation_handler_payload = Some(0);

            let c = Rc::clone(&copied);
            let mut context_object = TestContextObject::new(0);
            context_object.memory_mapping = unsafe {
                MemoryMapping::new_with_access_violation_handler(
                    regions,
                    &config,
                    SBPFVersion::V3,
                    Box::new(move |_, region, _, _, _, _| {
                        let mut vec = c.borrow_mut();
                        vec.extend_from_slice(&original);
                        region.redirect(&raw mut vec[..]);
                    }),
                )
                .unwrap()
            };
            let mut vm = EbpfVm::new(
                loader,
                *config.enabled_sbpf_versions.end(),
                &mut context_object,
                0,
            );
            let memory_mapping = unsafe { vm.memory_mapping.as_mut() };

            assert_eq!(
                memory_mapping
                    .map(AccessType::Load, ebpf::MM_REGION_SIZE, 1)
                    .unwrap()
                    .ptr()
                    .addr(),
                original.as_ptr().addr()
            );
            assert_eq!(
                memory_mapping
                    .load_first_attempt::<u8>(ebpf::MM_REGION_SIZE)
                    .unwrap(),
                11
            );
            assert_eq!(
                memory_mapping
                    .load_first_attempt::<u8>(ebpf::MM_REGION_SIZE + 1)
                    .unwrap(),
                22
            );
            assert!(copied.borrow().is_empty());

            memory_mapping.store_second_attempt(
                33u8,
                ebpf::MM_REGION_SIZE,
                vm.encrypted_host_address(),
            );
            assert_eq!(original[0], 11);
            assert_eq!(
                memory_mapping
                    .load_first_attempt::<u8>(ebpf::MM_REGION_SIZE)
                    .unwrap(),
                33
            );
            assert_eq!(
                memory_mapping
                    .load_first_attempt::<u8>(ebpf::MM_REGION_SIZE + 1)
                    .unwrap(),
                22
            );
        }
    }

    #[test]
    fn test_access_violation_handler_region_id() {
        for aligned_memory_mapping in [true, false] {
            let config = Config {
                aligned_memory_mapping,
                ..Config::default()
            };
            let loader = std::sync::Arc::new(BuiltinProgram::new_mock());
            let original1 = [11, 22];
            let original2 = [33, 44];
            let copied = Rc::new(RefCell::new(Vec::new()));

            let mut regions = vec![
                MemoryRegion::new(&raw const original1, ebpf::MM_REGION_SIZE),
                MemoryRegion::new(&raw const original2, ebpf::MM_REGION_SIZE * 2),
            ];
            regions[0].access_violation_handler_payload = Some(42);

            let c = Rc::clone(&copied);
            let mut context_object = TestContextObject::new(0);
            context_object.memory_mapping = unsafe {
                MemoryMapping::new_with_access_violation_handler(
                    regions,
                    &config,
                    SBPFVersion::V3,
                    Box::new(move |_, region, _, _, _, _| {
                        // check that the argument passed to MemoryRegion::new is then passed to the
                        // callback
                        assert_eq!(region.access_violation_handler_payload, Some(42));
                        let mut vec = c.borrow_mut();
                        vec.extend_from_slice(&original1);
                        region.redirect(&raw mut vec[..]);
                    }),
                )
                .unwrap()
            };
            let mut vm = EbpfVm::new(
                loader,
                *config.enabled_sbpf_versions.end(),
                &mut context_object,
                0,
            );
            let memory_mapping = unsafe { vm.memory_mapping.as_mut() };

            memory_mapping.store_second_attempt(
                55u8,
                ebpf::MM_REGION_SIZE,
                vm.encrypted_host_address(),
            );
            assert_eq!(original1[0], 11);
            assert_eq!(
                memory_mapping
                    .load_first_attempt::<u8>(ebpf::MM_REGION_SIZE)
                    .unwrap(),
                55
            );
        }
    }

    #[test]
    #[should_panic(expected = "AccessViolation")]
    fn test_map_access_violation_handler_error() {
        let config = Config::default();
        let original = [11, 22];

        let m = unsafe {
            MemoryMapping::new_with_access_violation_handler(
                vec![MemoryRegion::new(&raw const original, ebpf::MM_REGION_SIZE)],
                &config,
                SBPFVersion::V4,
                Box::new(default_access_violation_handler),
            )
            .unwrap()
        };

        m.map(AccessType::Store, ebpf::MM_REGION_SIZE, 1).unwrap();
    }

    #[test]
    #[should_panic(expected = "AccessViolation")]
    fn test_store_access_violation_handler_error() {
        let config = Config::default();
        let original = [11, 22];

        let m = unsafe {
            MemoryMapping::new_with_access_violation_handler(
                vec![MemoryRegion::new(&raw const original, ebpf::MM_REGION_SIZE)],
                &config,
                SBPFVersion::V4,
                Box::new(default_access_violation_handler),
            )
            .unwrap()
        };

        m.map(AccessType::Store, ebpf::MM_REGION_SIZE, 1).unwrap();
    }

    #[test]
    fn test_access_violation_region_identification() {
        let config = Config::default();
        let original = [11, 22];
        let region = 0x10_0000_0000;
        let m = unsafe {
            MemoryMapping::new(
                vec![MemoryRegion::new(&raw const original, region)],
                &config,
                SBPFVersion::V4,
            )
            .unwrap()
        };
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
        let config = Config {
            aligned_memory_mapping: false,
            ..Config::default()
        };

        let mem = [11, 12];
        let mapping = unsafe {
            MemoryMapping::new_with_access_violation_handler(
                vec![MemoryRegion::new(&raw const mem, ebpf::MM_REGION_SIZE)],
                &config,
                SBPFVersion::V4,
                Box::new(default_access_violation_handler),
            )
            .unwrap()
        };

        assert!(matches!(mapping.ty, MemoryMappingType::Aligned(_)));
    }

    #[test]
    fn test_different_region_sizes() {
        let mem1 = b"solana";
        let mem2 = b"is";
        let mem3 = b"cool";
        let mem4 = b"innit?";
        for region_size in [128 * 1024 * 1024, 256 * 1024 * 1024] {
            let mut mapping = unsafe {
                AlignedMemoryMapping::new_uninitialized(
                    vec![
                        MemoryRegion::new(&raw const mem1[..], region_size),
                        MemoryRegion::new(&raw const mem2[..], 2 * region_size),
                        MemoryRegion::new(&raw const mem3[..], 3 * region_size),
                    ],
                    region_size as usize,
                )
            };

            mapping.initialize().unwrap();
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
        for aligned in [true, false] {
            let config = Config {
                aligned_memory_mapping: aligned,
                ..Config::default()
            };
            let (a, b, c) = ([0xaau8; 8], [0xbbu8; 8], [0xccu8; 8]);
            let mut mapping = unsafe {
                MemoryMapping::new(
                    vec![
                        MemoryRegion::new(&raw const a[..], MM_REGION_SIZE),
                        MemoryRegion::new(&raw const b[..], 2 * MM_REGION_SIZE),
                        MemoryRegion::new(&raw const c[..], 3 * MM_REGION_SIZE),
                    ],
                    &config,
                    SBPFVersion::V3,
                )
            }
            .unwrap();
            let can_read = |m: &MemoryMapping, addr| {
                matches!(m.map(AccessType::Load, addr, 8), StableResult::Ok(_))
            };

            assert!(can_read(&mapping, 2 * MM_REGION_SIZE));
            mapping.get_regions_mut()[0] = MemoryRegion::new(&raw const a[..], 4 * MM_REGION_SIZE);
            mapping.initialize().unwrap();
            assert!(can_read(&mapping, 2 * MM_REGION_SIZE));
        }
    }

    const PAGE: usize = COMMIT_STEP as usize;
    const STACK_LEN: usize = 4 * PAGE + 100;
    type RegionConstructor = fn(*mut [u8], u64) -> MemoryRegion;

    fn both_mapping_configs() -> [Config; 2] {
        [false, true].map(|aligned_memory_mapping| Config {
            aligned_memory_mapping,
            ..Config::default()
        })
    }

    fn mapping_over(
        config: &Config,
        new_region: RegionConstructor,
        buffers: &mut [Vec<u8>; 3],
    ) -> MemoryMapping {
        let [stack, heap, input] = buffers;
        let regions = vec![
            new_region(&raw mut stack[..], ebpf::MM_STACK_START),
            new_region(&raw mut heap[..], ebpf::MM_HEAP_START),
            MemoryRegion::new(&raw mut input[..], ebpf::MM_INPUT_START),
        ];
        unsafe { MemoryMapping::new(regions, config, SBPFVersion::V3) }.unwrap()
    }

    fn zeroed_buffers() -> [Vec<u8>; 3] {
        [vec![0; STACK_LEN], vec![0; PAGE], vec![0; 16]]
    }

    fn store_one_byte(mapping: &MemoryMapping, vm_addr: u64) {
        let host = mapping.map(AccessType::Store, vm_addr, 1).unwrap();
        unsafe { host.ptr_mut().cast::<u8>().write(1) };
    }

    #[test]
    fn test_region_size_is_unchanged_by_capacity() {
        type FieldsWithoutCapacity = (HostBuffer, u64, Option<u16>);
        assert_eq!(
            mem::size_of::<MemoryRegion>(),
            mem::size_of::<FieldsWithoutCapacity>()
        );
    }

    #[test]
    fn test_growable_region_grows_through_shared_map() {
        let stack = ebpf::MM_STACK_START;
        for config in both_mapping_configs() {
            let mapping = mapping_over(&config, MemoryRegion::new_growable, &mut zeroed_buffers());
            let committed_len = |vm_addr| mapping.committed_len(vm_addr).unwrap();
            assert_eq!(committed_len(stack), 0);
            assert_eq!(committed_len(ebpf::MM_INPUT_START), 16);

            store_one_byte(&mapping, stack + PAGE as u64);
            assert_eq!(committed_len(stack), 2 * PAGE);
            let reloaded = mapping
                .map(AccessType::Load, stack + PAGE as u64, 1)
                .unwrap();
            assert_eq!(unsafe { *reloaded.ptr().cast::<u8>() }, 1);

            store_one_byte(&mapping, stack + STACK_LEN as u64 - 1);
            assert_eq!(committed_len(stack), STACK_LEN);
            assert_eq!(committed_len(ebpf::MM_HEAP_START), 0);
        }
    }

    #[test]
    fn test_committed_len_survives_initialize_and_replace_region() {
        let (stack, heap) = (ebpf::MM_STACK_START, ebpf::MM_HEAP_START);
        for config in both_mapping_configs() {
            let mut buffers = zeroed_buffers();
            let mut mapping = mapping_over(&config, MemoryRegion::new_growable, &mut buffers);
            store_one_byte(&mapping, stack + 2 * PAGE as u64);
            store_one_byte(&mapping, heap);

            mapping.initialize().unwrap();
            assert_eq!(mapping.committed_len(stack), Some(3 * PAGE));
            assert_eq!(mapping.committed_len(heap), Some(PAGE));

            store_one_byte(&mapping, stack + 3 * PAGE as u64);
            let (index, region) = mapping.find_region(stack).unwrap();
            unsafe { mapping.replace_region(index, region.clone()) }.unwrap();
            assert_eq!(mapping.committed_len(stack), Some(4 * PAGE));

            let smaller = MemoryRegion::new_growable(&raw mut buffers[1][..], stack);
            unsafe { mapping.replace_region(index, smaller) }.unwrap();
            assert_eq!(mapping.committed_len(stack), Some(PAGE));
        }
    }

    #[test]
    fn test_make_immutable_keeps_and_redirect_clears_capacity() {
        let mut buffers = zeroed_buffers();
        let mut region = MemoryRegion::new_growable(&raw mut buffers[0][..], ebpf::MM_STACK_START);
        region.raise_committed_len(PAGE);
        let mut immutable = region.clone();
        immutable.make_immutable();
        assert_eq!((immutable.host.len(), immutable.len()), (PAGE, STACK_LEN));
        unsafe { region.redirect(&raw mut buffers[2][..]) };
        assert_eq!(
            (region.host.len(), region.capacity, region.len()),
            (16, 0, 16)
        );
    }

    #[test]
    fn test_growable_regions_rejected_as_replacement_and_beyond_limit() {
        let config = Config::default();
        let mut buffers = zeroed_buffers();
        let mut mapping = mapping_over(&config, MemoryRegion::new_growable, &mut buffers);
        let input = MemoryRegion::new_growable(&raw mut buffers[2][..], ebpf::MM_INPUT_START);
        let (index, _) = mapping.find_region(ebpf::MM_INPUT_START).unwrap();
        assert!(unsafe { mapping.replace_region(index, input) }.is_err());

        let regions = (1u64..=3)
            .map(|slot| {
                let buffer = Box::leak(Box::new([0u8; 16]));
                MemoryRegion::new_growable(&raw mut buffer[..], slot * ebpf::MM_REGION_SIZE)
            })
            .collect();
        let result = unsafe { MemoryMapping::new(regions, &config, SBPFVersion::V3) };
        assert!(matches!(result, Err(EbpfError::InvalidMemoryRegion(2))));
    }

    #[test]
    fn test_growable_region_maps_like_fixed_region_and_commits_only_nonempty_hits() {
        let stack_len = STACK_LEN as u64;
        for config in both_mapping_configs() {
            for (offset, len) in [
                (0, 0),
                (stack_len, 0),
                (stack_len + 1, 0),
                (stack_len - 8, 8),
                (stack_len - 4, 8),
                (stack_len, 1),
                (PAGE as u64 - 4, 8),
                (0, stack_len + 1),
                (1, u64::MAX),
                (u64::MAX, 1),
            ] {
                for access_type in [AccessType::Load, AccessType::Store] {
                    let map = |new_region| {
                        let mapping = mapping_over(&config, new_region, &mut zeroed_buffers());
                        let vm_addr = ebpf::MM_STACK_START.wrapping_add(offset);
                        let result = mapping
                            .map(access_type, vm_addr, len)
                            .map(|host| host.len());
                        let committed_len = mapping.committed_len(ebpf::MM_STACK_START).unwrap();
                        (format!("{result:?}"), committed_len)
                    };
                    let (growable, committed_len) = map(MemoryRegion::new_growable);
                    let context = (config.aligned_memory_mapping, offset, len, access_type);
                    assert_eq!(growable, map(MemoryRegion::new).0, "{context:?}");
                    assert_eq!(committed_len == 0, !growable.starts_with("Ok") || len == 0);
                }
            }
        }
    }
}
