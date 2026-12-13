# Shared by boot and tests/processes. Run from the project root.
build_image() {
    linker=$1
    shift
    mise exec rust@1.98.1 -- rustc --edition=2024 --target=aarch64-unknown-none-softfloat \
        -C opt-level=s -C panic=abort -C link-arg="-T$linker" -C link-arg=--oformat=binary "$@"
}

# The same, keeping the ELF for images the runner loads segment by segment.
build_elf() {
    linker=$1
    shift
    mise exec rust@1.98.1 -- rustc --edition=2024 --target=aarch64-unknown-none-softfloat \
        -C opt-level=s -C panic=abort -C strip=symbols -C link-arg="-T$linker" "$@"
}
