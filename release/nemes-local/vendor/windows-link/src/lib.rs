//! Standalone-only adaptation of Microsoft's windows-link 0.2.1 (MIT).
//! Source: https://crates.io/crates/windows-link/0.2.1
//! The original license is in ../license-mit.
#![no_std]

/// Defines an external function to import.
#[cfg(all(windows, target_arch = "x86"))]
#[macro_export]
macro_rules! link {
    ($library:literal $abi:literal $($link_name:literal)? fn $($function:tt)*) => (
        #[link(name = $library, kind = "raw-dylib", modifiers = "+verbatim", import_name_type = "undecorated")]
        extern $abi {
            $(#[link_name=$link_name])?
            pub fn $($function)*;
        }
    )
}

/// Defines an external function to import.
#[cfg(all(windows, not(target_arch = "x86")))]
#[macro_export]
macro_rules! link {
    // GPUI 0.3 reads a NUL-terminated UTF-16 jump-list description. Both
    // functions count UTF-16 code units before the terminator. Server 2016
    // lacks the inbox ICU library, which would prevent either GUI from loading.
    // Match the exact windows 0.62.2 binding and retain every other import.
    ("icuuc.dll" "C" fn u_strlen(s : *const u16) -> i32) => {
        #[cfg(target_arch = "x86_64")]
        $crate::link!("kernel32.dll" "system" "lstrlenW" fn u_strlen(s : *const u16) -> i32);
        #[cfg(not(target_arch = "x86_64"))]
        $crate::link!("icuuc.dll" "C" "u_strlen" fn u_strlen(s : *const u16) -> i32);
    };
    ($library:literal $abi:literal $($link_name:literal)? fn $($function:tt)*) => (
        #[link(name = $library, kind = "raw-dylib", modifiers = "+verbatim")]
        extern $abi {
            $(#[link_name=$link_name])?
            pub fn $($function)*;
        }
    )
}

/// Defines an external function to import.
#[cfg(not(windows))]
#[macro_export]
macro_rules! link {
    ($library:literal $abi:literal $($link_name:literal)? fn $($function:tt)*) => (
        extern $abi {
            pub fn $($function)*;
        }
    )
}
