/// Ask the process allocator to return unused pages where the platform offers
/// an explicit reclaim operation. An allocator may have no pages to release.
pub(super) fn reclaim_allocator_memory() {
    #[cfg(all(target_os = "linux", target_env = "gnu"))]
    // SAFETY: malloc_trim is thread-safe and takes a padding size in bytes.
    unsafe {
        libc::malloc_trim(0);
    }

    #[cfg(target_os = "android")]
    {
        // mallopt is available from API 26, whereas the app supports API 24.
        // M_PURGE is implemented from API 28 and older allocators ignore it.
        const M_PURGE: libc::c_int = -101;
        type Mallopt = unsafe extern "C" fn(libc::c_int, libc::c_int) -> libc::c_int;
        // SAFETY: RTLD_DEFAULT finds the live bionic symbol without adding a
        // load-time dependency. Its signature matches the NDK's malloc.h.
        unsafe {
            let symbol = libc::dlsym(libc::RTLD_DEFAULT, c"mallopt".as_ptr());
            if !symbol.is_null() {
                let mallopt = std::mem::transmute::<*mut libc::c_void, Mallopt>(symbol);
                mallopt(M_PURGE, 0);
            }
        }
    }

    #[cfg(windows)]
    {
        use windows_sys::Win32::System::Memory::{HeapOptimizeResources, HeapSetInformation};
        use windows_sys::Win32::System::SystemServices::{
            HEAP_OPTIMIZE_RESOURCES_CURRENT_VERSION, HEAP_OPTIMIZE_RESOURCES_INFORMATION,
        };

        let info = HEAP_OPTIMIZE_RESOURCES_INFORMATION {
            Version: HEAP_OPTIMIZE_RESOURCES_CURRENT_VERSION,
            Flags: 0,
        };
        // SAFETY: This information class accepts a null handle for the
        // process heaps and reads a correctly sized versioned structure.
        unsafe {
            HeapSetInformation(
                std::ptr::null_mut(),
                HeapOptimizeResources,
                (&raw const info).cast(),
                std::mem::size_of_val(&info),
            );
        }
    }
}
