//! The release and test `vyane` binaries load the shell DLLs on first use.
//!
//! `shell32.dll` and `combase.dll` are only needed to resolve known folders.
//! Importing them eagerly costs every process a few milliseconds before
//! `main`. This reads the PE import tables of the built binary and fails if
//! either DLL moves back to the eager import list.

#![cfg(all(windows, target_env = "msvc"))]
#![allow(clippy::unwrap_used)]

const IMPORT_DIRECTORY: usize = 1;
const DELAY_IMPORT_DIRECTORY: usize = 13;

struct Image {
    bytes: Vec<u8>,
    sections: Vec<(u32, u32, u32)>,
    directories: Vec<(u32, u32)>,
}

fn u16_at(bytes: &[u8], offset: usize) -> u16 {
    u16::from_le_bytes(bytes[offset..offset + 2].try_into().unwrap())
}

fn u32_at(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + 4].try_into().unwrap())
}

impl Image {
    fn read(path: &str) -> Self {
        let bytes = std::fs::read(path).unwrap();
        let pe = u32_at(&bytes, 0x3c) as usize;
        assert_eq!(&bytes[pe..pe + 4], b"PE\0\0");
        let sections = usize::from(u16_at(&bytes, pe + 6));
        let optional_size = usize::from(u16_at(&bytes, pe + 20));
        let optional = pe + 24;
        assert_eq!(u16_at(&bytes, optional), 0x20b, "expected a PE32+ image");
        let count = u32_at(&bytes, optional + 108) as usize;
        let directories = (0..count)
            .map(|index| {
                let entry = optional + 112 + index * 8;
                (u32_at(&bytes, entry), u32_at(&bytes, entry + 4))
            })
            .collect();
        let sections = (0..sections)
            .map(|index| {
                let header = optional + optional_size + index * 40;
                (
                    u32_at(&bytes, header + 12),
                    u32_at(&bytes, header + 8).max(u32_at(&bytes, header + 16)),
                    u32_at(&bytes, header + 20),
                )
            })
            .collect();
        Self {
            bytes,
            sections,
            directories,
        }
    }

    fn offset(&self, rva: u32) -> usize {
        let (address, _, raw) = self
            .sections
            .iter()
            .copied()
            .find(|(address, size, _)| *address <= rva && rva < address + size)
            .unwrap();
        (rva - address + raw) as usize
    }

    fn name(&self, rva: u32) -> String {
        let start = self.offset(rva);
        let end = start + self.bytes[start..].iter().position(|b| *b == 0).unwrap();
        String::from_utf8_lossy(&self.bytes[start..end]).to_ascii_lowercase()
    }

    /// DLL names from one import directory whose descriptors are `stride`
    /// bytes long and carry the name RVA at `name_field`.
    fn dlls(&self, directory: usize, stride: usize, name_field: usize) -> Vec<String> {
        let Some(&(rva, _)) = self.directories.get(directory) else {
            return Vec::new();
        };
        if rva == 0 {
            return Vec::new();
        }
        let mut names = Vec::new();
        let mut descriptor = self.offset(rva);
        loop {
            let name = u32_at(&self.bytes, descriptor + name_field);
            if name == 0 {
                return names;
            }
            names.push(self.name(name));
            descriptor += stride;
        }
    }
}

#[test]
fn shell_dlls_are_delay_loaded_not_imported_at_startup() {
    let image = Image::read(env!("CARGO_BIN_EXE_vyane"));
    let eager = image.dlls(IMPORT_DIRECTORY, 20, 12);
    let delayed = image.dlls(DELAY_IMPORT_DIRECTORY, 32, 4);
    for dll in ["shell32.dll", "combase.dll"] {
        assert!(
            !eager.iter().any(|name| name == dll),
            "{dll} is imported at startup: {eager:?}"
        );
    }
    assert!(
        delayed.iter().any(|name| name == "shell32.dll"),
        "shell32.dll should be delay-loaded: {delayed:?}"
    );
}
