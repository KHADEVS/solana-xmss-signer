//! Compiles the portable core (`../core`), the same C the device runs, and
//! the few plain calls of `shim.c` in front of it.

use std::path::Path;

fn main() {
    let core = Path::new("../core");
    let sources = [
        core.join("xmss_core.c"),
        core.join("xmss_host.c"),
        core.join("squads_vote.c"),
        core.join("vector_migrate.c"),
        core.join("vector_parts.c"),
        core.join("portable").join("xh_portable.c"),
        Path::new("shim.c").to_path_buf(),
    ];
    let mut build = cc::Build::new();
    build.include(core).include(core.join("portable"));
    for source in &sources {
        build.file(source);
        println!("cargo:rerun-if-changed={}", source.display());
    }
    for header in [
        "xmss_core.h",
        "xmss_host.h",
        "xmss_hash.h",
        "xmss_profiles.h",
        "squads_vote.h",
        "vector_migrate.h",
        "vector_parts.h",
        "portable/xh_backend.h",
    ] {
        println!("cargo:rerun-if-changed={}", core.join(header).display());
    }
    build.compile("xmss_signer_core");
}
