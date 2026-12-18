//! Resolve only the running image for the UAC handoff. The loader's spelling
//! of its path may include a junction that must not be followed for writes.
use super::check_local_path;
use anyhow::{Context, Result, ensure};
use std::{
    ffi::OsString,
    fs::File,
    io,
    os::windows::{ffi::OsStringExt, fs::OpenOptionsExt, io::AsRawHandle},
    path::PathBuf,
};
use windows_sys::Win32::{
    Storage::FileSystem::*,
    System::{
        LibraryLoader::GetModuleHandleW,
        ProcessStatus::K32GetMappedFileNameW,
        SystemServices::{IO_REPARSE_TAG_CLOUD, IO_REPARSE_TAG_CLOUD_MASK, IO_REPARSE_TAG_WOF},
        Threading::GetCurrentProcess,
    },
};

pub(crate) struct Image {
    pub path: PathBuf,
    // Deny delete sharing on the path and writes to the image until runas returns.
    _guards: Vec<File>,
}

// Map the physical volume of the loaded image, never an arbitrary input
// path. Do not walk a junction or contact a file server to resolve a target.
fn local_image_path(native: &[u16]) -> Result<PathBuf> {
    let mut mapping = vec![0u16; 32768];
    for letter in b'A'..=b'Z' {
        let drive = [u16::from(letter), u16::from(b':'), 0];
        // SAFETY: drive is NUL terminated and mapping owns the indicated capacity.
        let len =
            unsafe { QueryDosDeviceW(drive.as_ptr(), mapping.as_mut_ptr(), mapping.len() as u32) }
                as usize;
        if len == 0 {
            continue;
        }
        let volume = mapping[..len].split(|&c| c == 0).next().unwrap_or_default();
        let Some(tail) = native.strip_prefix(volume) else {
            continue;
        };
        if tail.first() != Some(&u16::from(b'\\'))
            || !String::from_utf16_lossy(volume).starts_with(r"\Device\HarddiskVolume")
        {
            continue;
        }
        let mut path = OsString::from_wide(&drive[..2]);
        path.push(OsString::from_wide(tail));
        return Ok(path.into());
    }
    anyhow::bail!("无法定位本机程序卷 / Cannot locate the local image volume")
}

fn local_attributes(info: &FILE_ATTRIBUTE_TAG_INFO) -> bool {
    let attrs = info.FileAttributes;
    if attrs & FILE_ATTRIBUTE_REPARSE_POINT == 0 {
        return true;
    }
    // Only resident cloud files and WOF compression. Neither redirects the name.
    let tag = info.ReparseTag;
    attrs
        & (FILE_ATTRIBUTE_OFFLINE
            | FILE_ATTRIBUTE_RECALL_ON_OPEN
            | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS)
        == 0
        && (tag == IO_REPARSE_TAG_WOF || tag & !IO_REPARSE_TAG_CLOUD_MASK == IO_REPARSE_TAG_CLOUD)
}

pub(crate) fn current_image() -> Result<Image> {
    let mut native = vec![0u16; 32768];
    // SAFETY: null selects this process's main image. The module stays mapped
    // while this code runs, and native has space for the reported WCHAR count.
    let n = unsafe {
        let image = GetModuleHandleW(std::ptr::null());
        ensure!(!image.is_null(), "Cannot identify the running image");
        K32GetMappedFileNameW(
            GetCurrentProcess(),
            image,
            native.as_mut_ptr(),
            native.len() as u32,
        )
    } as usize;
    ensure!(
        n != 0 && n < native.len(),
        "Cannot resolve the mapped image"
    );
    native.truncate(n);
    let path = local_image_path(&native)?;
    ensure!(
        path.extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("exe")),
        "Expected an executable"
    );
    let mut guards = Vec::new();
    let path = check_local_path(&path, |part| {
        let last = part == path;
        let mut options = File::options();
        if last {
            options.read(true).share_mode(FILE_SHARE_READ);
        } else {
            options
                .access_mode(FILE_READ_ATTRIBUTES)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE);
        }
        let file = options
            .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
            .open(part)?;
        let mut info = FILE_ATTRIBUTE_TAG_INFO::default();
        // SAFETY: file stays open and info is writable for the indicated size.
        if unsafe {
            GetFileInformationByHandleEx(
                file.as_raw_handle(),
                FileAttributeTagInfo,
                (&raw mut info).cast(),
                size_of_val(&info) as u32,
            )
        } == 0
        {
            return Err(io::Error::last_os_error().into());
        }
        ensure!(
            local_attributes(&info)
                && (info.FileAttributes & FILE_ATTRIBUTE_DIRECTORY == 0) == last,
            "程序路径不能重定向 / Unsafe image path"
        );
        guards.push(file);
        Ok(())
    })?;
    let file = guards.last().context("Missing image handle")?;
    let mut resolved = vec![0u16; 32768];
    // SAFETY: the file handle and the output buffer are live for the call.
    let count = unsafe {
        GetFinalPathNameByHandleW(
            file.as_raw_handle(),
            resolved.as_mut_ptr(),
            resolved.len() as u32,
            VOLUME_NAME_NT,
        )
    } as usize;
    ensure!(
        resolved.get(..count) == Some(native.as_slice()),
        "程序路径已变更 / Image path changed"
    );
    Ok(Image {
        path,
        _guards: guards,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_resident_non_redirecting_tags_are_accepted() {
        for (tag, extra, ok) in [
            (IO_REPARSE_TAG_CLOUD, 0, true),
            (IO_REPARSE_TAG_CLOUD | 0x3000, 0, true),
            (IO_REPARSE_TAG_WOF, 0, true),
            (IO_REPARSE_TAG_CLOUD, FILE_ATTRIBUTE_OFFLINE, false),
            (
                IO_REPARSE_TAG_CLOUD,
                FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS,
                false,
            ),
            (0xa0000003, 0, false), // mount point
            (0xa000000c, 0, false), // symlink
            (0, 0, false),
        ] {
            assert_eq!(
                local_attributes(&FILE_ATTRIBUTE_TAG_INFO {
                    FileAttributes: FILE_ATTRIBUTE_REPARSE_POINT | extra,
                    ReparseTag: tag,
                }),
                ok
            );
        }
    }

    #[test]
    fn running_image_through_junction_resolves_without_relaxing_output_paths() -> Result<()> {
        use std::process::Command;
        let image = current_image()?;
        assert!(image.path.is_file());
        if let Some(expected) = std::env::var_os("NEMES_TEST_IMAGE_TARGET") {
            assert_eq!(image.path, PathBuf::from(expected));
            return Ok(());
        }
        let tmp = tempfile::tempdir()?;
        let link = tmp.path().join("alias");
        let status = Command::new("cmd.exe")
            .args(["/d", "/c", "mklink", "/J"])
            .arg(&link)
            .arg(image.path.parent().unwrap())
            .status()?;
        ensure!(status.success(), "Test junction could not be created");
        let alias = link.join(image.path.file_name().unwrap());
        assert!(super::super::safe_path(&alias, false).is_err());
        let child = Command::new(alias)
            .arg("running_image_through_junction_resolves_without_relaxing_output_paths")
            .env("NEMES_TEST_IMAGE_TARGET", &image.path)
            .output()?;
        std::fs::remove_dir(&link)?;
        let output = String::from_utf8_lossy(&child.stdout);
        ensure!(
            child.status.success() && output.contains("1 passed"),
            "{output} {}",
            String::from_utf8_lossy(&child.stderr)
        );
        Ok(())
    }
}
