use std::{
    ffi::{CStr, OsStr},
    io,
    mem::MaybeUninit,
    os::unix::ffi::OsStrExt,
    path::PathBuf,
    ptr,
};

pub(super) fn home(uid: u32) -> io::Result<PathBuf> {
    for size in [4096, 16_384, 65_536] {
        let mut buffer = vec![0_u8; size];
        let mut entry = MaybeUninit::<libc::passwd>::uninit();
        let mut result = ptr::null_mut();
        // The backing storage and output pointers remain valid until the
        // home directory has been copied into the returned owned path.
        let status = unsafe {
            libc::getpwuid_r(
                uid,
                entry.as_mut_ptr(),
                buffer.as_mut_ptr().cast(),
                buffer.len(),
                &mut result,
            )
        };
        if status == libc::ERANGE {
            continue;
        }
        if status != 0 {
            return Err(io::Error::from_raw_os_error(status));
        }
        if !result.is_null() {
            let directory = unsafe { (*result).pw_dir };
            if !directory.is_null() {
                let value = unsafe { CStr::from_ptr(directory) };
                return Ok(PathBuf::from(OsStr::from_bytes(value.to_bytes())));
            }
        }
        break;
    }
    Err(io::Error::other(
        "cannot resolve the service user's account home",
    ))
}
