# Releasing `paygate-client`

The client is the Rust `paygate` binary. It is not published to crates.io, and
this repository has no prebuilt GitHub Release. Until a reviewed Rust release
workflow exists, install from a reviewed source commit with
`cargo install --locked --path .`, as described in the
[project README](../README.md).

The old Python package is not on PyPI, and its publishing workflow has been
removed. Do not present `pipx install paygate-client` or
`pip install paygate-client` as a way to install this client.
