pub(super) use crate::driver_stage::Stage;
#[cfg(test)]
use std::fs;
use std::{io, path::Path};

const FILES: [(&str, u64, &str); 5] = [
    (
        "winws.exe",
        203776,
        "affb4f69d2ea302a7abccd5325d81826e140ddae014f1e070bc4a6c0dd555188",
    ),
    (
        "WinDivert.dll",
        47616,
        "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2",
    ),
    (
        "cygwin1.dll",
        2954293,
        "103104a52e5293ce418944725df19e2bf81ad9269b9a120d71d39028e821499b",
    ),
    (
        "WinDivert64.sys",
        94144,
        "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
    ),
    (
        "tls_clienthello_max_ru.bin",
        664,
        "4ee0870abe0a0128600b0095189987ba1d210dae8bf963bc725aff49cf922624",
    ),
];

impl Stage {
    pub(super) fn new(dir: &Path) -> io::Result<Self> {
        Self::prepare(dir, "packet-lab", &FILES)
    }
}

// Only reads pinned fixtures next to this test binary. The driver module
// is not linked in tests, and none of the copied executables are launched.
#[cfg(test)]
#[test]
#[ignore = "requires a disposable Windows guest and the pinned packet-lab folder"]
fn stage_and_release_verified_files_without_activation() -> io::Result<()> {
    let exe = std::env::current_exe()?;
    let dir = exe.parent().unwrap();
    for explicit_close in [true, false] {
        let stage = Stage::new(dir)?;
        let path = stage.dir().to_owned();
        assert_eq!(fs::read_dir(&path)?.count(), FILES.len());
        if explicit_close {
            stage.close()?;
        } else {
            drop(stage);
        }
        assert!(!path.try_exists()?);
    }

    // Exercise rollback after the first four files were staged. Modify
    // only a disposable copy of the last file and preserve its length.
    let scratch = dir.join(format!("test-input-{:016x}", getrandom::u64().unwrap()));
    fs::create_dir(&scratch)?;
    let rejected = (|| -> io::Result<bool> {
        let input = scratch.join("packet-lab");
        fs::create_dir(&input)?;
        for (name, _, _) in FILES {
            fs::copy(dir.join("packet-lab").join(name), input.join(name))?;
        }
        let (last, length, _) = FILES.last().unwrap();
        fs::write(input.join(last), vec![0; *length as usize])?;
        Ok(matches!(Stage::new(&scratch), Err(e)
            if e.to_string() == "Unexpected lab dependency hash or length"))
    })();
    fs::remove_dir_all(&scratch)?;
    assert!(rejected?);
    Ok(())
}
