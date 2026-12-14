//! Unmodified AMD64 binaries from WinDivert-2.2.2-A.zip. No upstream
//! executable, profile, or traffic sample is a dependency of this feature.
use crate::driver_stage;
use std::{io, path::Path};

pub(super) const DLL: (&str, u64, &str) = (
    "WinDivert.dll",
    47616,
    "c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2",
);
const SYS: (&str, u64, &str) = (
    "WinDivert64.sys",
    94144,
    "8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2",
);
pub(super) struct Stage(driver_stage::Stage);
impl Stage {
    pub(super) fn new(dir: &Path) -> io::Result<Self> {
        driver_stage::Stage::prepare(dir, "media-driver", &[DLL, SYS]).map(Self)
    }
    pub(super) fn dir(&self) -> &Path {
        self.0.dir()
    }
    pub(super) fn close(self) -> io::Result<()> {
        self.0.close()
    }
}
