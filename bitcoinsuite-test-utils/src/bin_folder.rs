use std::path::PathBuf;

pub fn bin_folder() -> PathBuf {
    std::env::var_os("BITCOINSUITE_BIN_DIR")
        .expect("Missing BITCOINSUITE_BIN_DIR environment variable")
        .into()
}

/// Returns the test binary folder for the lotusd-dependent tests, or `None`
/// (with a printed skip reason) when the lotusd binaries are unavailable, so
/// those tests skip cleanly instead of panicking.
///
/// The lotusd fixture is not fetched by CI: the pinned 4.3.3 release tarball
/// is unavailable (HTTP 403), so the CI subset leaves it out. The local gate
/// installs a recent lotusd release and exposes it as
/// `$BITCOINSUITE_BIN_DIR/lotusd/bin/{lotusd,lotus-cli}`.
pub fn lotusd_bin_folder() -> Option<PathBuf> {
    let bin_dir = match std::env::var_os("BITCOINSUITE_BIN_DIR") {
        Some(bin_dir) => PathBuf::from(bin_dir),
        None => {
            eprintln!(
                "skipping lotusd test: BITCOINSUITE_BIN_DIR is not set; \
                 set it to a folder containing lotusd/bin with the lotusd \
                 and lotus-cli binaries to run this test"
            );
            return None;
        }
    };
    let lotusd_bin_dir = bin_dir.join("lotusd").join("bin");
    for binary in [
        lotusd_bin_dir.join("lotusd"),
        lotusd_bin_dir.join("lotus-cli"),
    ] {
        if !binary.is_file() {
            eprintln!(
                "skipping lotusd test: {} not found; install a lotusd \
                 release and put lotusd and lotus-cli in {} to run this test",
                binary.display(),
                lotusd_bin_dir.display(),
            );
            return None;
        }
    }
    Some(bin_dir)
}
