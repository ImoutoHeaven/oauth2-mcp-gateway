use core::ffi::c_void;
use std::sync::OnceLock;
use windows_sys::Win32::Foundation::FreeLibrary;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LoadLibraryW};

// YY_Thunks_for_Win7.obj leaves `CoTaskMemAlloc` unresolved (`U __imp_CoTaskMemAlloc`) and
// embeds `/DEFAULTLIB:"Ole32.lib"`. Newer Windows 10/11 SDK `Ole32.lib` redirects
// `CoTaskMemAlloc` to Win8+ `combase.dll`, which does not exist on Windows 7. Defining
// `__imp_CoTaskMemAlloc` directly satisfies `link.exe` before `ole32.lib` is searched and
// forwards calls to `ole32.dll` at runtime.
type Alloc = unsafe extern "system" fn(usize) -> *mut c_void;

#[used]
#[unsafe(export_name = "__imp_CoTaskMemAlloc")]
static IMP_CO_TASK_MEM_ALLOC: Alloc = cotaskmemalloc_win7;

fn allocator() -> Option<Alloc> {
    static ALLOC: OnceLock<Alloc> = OnceLock::new();
    if let Some(&alloc) = ALLOC.get() {
        return Some(alloc);
    }
    // Resolve outside the once cell: the Windows loader may already hold its own lock.
    // SAFETY: the literal is a NUL-terminated UTF-16 module name.
    let module = unsafe { LoadLibraryW(windows_sys::w!("ole32.dll")) };
    if module.is_null() {
        return None;
    }
    // SAFETY: this call owns a module reference and the export name is NUL-terminated.
    if let Some(proc) = unsafe { GetProcAddress(module, c"CoTaskMemAlloc".as_ptr().cast()) } {
        // SAFETY: this ole32 export's signature is exactly Alloc.
        let alloc =
            unsafe { core::mem::transmute::<unsafe extern "system" fn() -> isize, Alloc>(proc) };
        if ALLOC.set(alloc).is_ok() {
            // Keep this single reference while the published function pointer is callable.
            return Some(alloc);
        }
    }
    // SAFETY: release our unused reference on lookup failure or a racing initialization.
    unsafe { FreeLibrary(module) };
    ALLOC.get().copied()
}

unsafe extern "system" fn cotaskmemalloc_win7(cb: usize) -> *mut c_void {
    allocator().map_or(core::ptr::null_mut(), |alloc| {
        // SAFETY: allocator retains the resolved function's module for process lifetime.
        unsafe { alloc(cb) }
    })
}

#[test]
fn thunk_resolves_the_same_callable_across_threads() {
    let addresses: Vec<_> = (0..4)
        .map(|_| std::thread::spawn(|| allocator().expect("ole32!CoTaskMemAlloc")))
        .collect();
    let alloc = allocator().unwrap();
    for join in addresses {
        assert!(std::ptr::fn_addr_eq(alloc, join.join().unwrap()));
    }
}
