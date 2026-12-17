{
  # The test tools of pqauth (QA-16). An application that uses pqauth does not use this flake.
  description = "pqauth: pinned Rust toolchains and test tools";

  inputs = {
    nixpkgs.url = "github:NixOS/nixpkgs/nixos-unstable";
    rust-overlay = {
      url = "github:oxalica/rust-overlay";
      inputs.nixpkgs.follows = "nixpkgs";
    };
  };

  outputs =
    { nixpkgs, rust-overlay, ... }:
    let
      # CI runs only on Linux (WS-6). A contributor on macOS can also use the flake (QA-16).
      systems = [
        "x86_64-linux"
        "aarch64-linux"
        "aarch64-darwin"
      ];
      forAllSystems = f: nixpkgs.lib.genAttrs systems (system: f system);

      # The MSRV comes from the root Cargo.toml (WS-4). Thus it has one source.
      msrv = (builtins.fromTOML (builtins.readFile ./Cargo.toml)).workspace.package.rust-version;

      # One development shell for each supported major version of Postgres (QA-16).
      postgresVersions = [
        "15"
        "16"
        "17"
        "18"
        "19"
      ];
      defaultPostgres = "18";

      shellsFor =
        system:
        let
          pkgs = import nixpkgs {
            inherit system;
            overlays = [ rust-overlay.overlays.default ];
          };

          rustWith =
            toolchain:
            toolchain.override {
              extensions = [
                "clippy"
                "rustfmt"
                # cargo-llvm-cov reads llvm-cov and llvm-profdata from the toolchain (QA-14).
                "llvm-tools-preview"
              ];
              # wasm32-wasip1 runs the tests of the foundation crates in wasmtime (QA-1).
              targets = [
                "wasm32-unknown-unknown"
                "wasm32-wasip1"
              ];
            };
          stable = rustWith pkgs.rust-bin.stable.latest.default;
          msrvToolchain = rustWith pkgs.rust-bin.stable."${msrv}.0".default;

          # The tools of the tests (QA-13, QA-16). The wrangler package contains the local
          # Workers runtime (workerd and miniflare).
          testTools = [
            pkgs.nodejs
            # The compiler examines the types of the TypeScript client (API-11, QA-13).
            pkgs.typescript
            pkgs.go
            pkgs.sqlx-cli
            pkgs.wrangler
            pkgs.cargo-fuzz
            # The runner of the wasm32-wasip1 tests (QA-1). It is a tool, not a crate dependency.
            pkgs.wasmtime
            pkgs.cargo-llvm-cov
            pkgs.cargo-mutants
            # The supply-chain gates (DEP-1, DEP-3).
            pkgs.cargo-deny
            pkgs.cargo-vet
          ];

          # The tools that build the test Worker (QA-16). worker-build downloads each tool that
          # its variable does not name. Thus the shell names all of them.
          workerTools = [
            pkgs.worker-build
            pkgs.wasm-bindgen-cli
            pkgs.binaryen
            pkgs.esbuild
          ]
          # scripts/no-network.sh makes a network namespace with these two tools.
          ++ pkgs.lib.optionals pkgs.stdenv.hostPlatform.isLinux [
            pkgs.util-linux
            pkgs.iproute2
          ];
          workerVariables = {
            WASM_BINDGEN_BIN = "${pkgs.wasm-bindgen-cli}/bin/wasm-bindgen";
            WASM_OPT_BIN = "${pkgs.binaryen}/bin/wasm-opt";
            ESBUILD_BIN = "${pkgs.esbuild}/bin/esbuild";
          };

          shell =
            rust: postgres:
            pkgs.mkShell (
              {
                packages = [
                  rust
                  pkgs."postgresql_${postgres}"
                ]
                ++ testTools
                ++ workerTools;
              }
              // workerVariables
            );

          # The shell of `cargo xtask conformance` (QA-5, QA-16). Only this shell has these tools.
          # MongoDB has the SSPL license, which is not a free license. This package set permits
          # only MongoDB, by its name. Its package is the binary of MongoDB, thus Nix does not
          # compile it.
          conformancePkgs = import nixpkgs {
            inherit system;
            config.allowUnfreePredicate = package: nixpkgs.lib.getName package == "mongodb-ce";
          };
          conformanceSuite = pkgs.callPackage ./tests/conformance/suite.nix { };
          conformanceShell = pkgs.mkShell {
            packages = [
              stable
              conformancePkgs.mongodb-ce
              pkgs.jdk21_headless
              pkgs.nginx
              pkgs.openssl
              pkgs.curl
            ];
            # The xtask starts this file. The shell builds it one time.
            PQAUTH_CONFORMANCE_SUITE = "${conformanceSuite}/share/fapi-test-suite.jar";
          };

          postgresShells = builtins.listToAttrs (
            map (version: {
              name = "postgres${version}";
              value = shell stable version;
            }) postgresVersions
          );
        in
        postgresShells
        // {
          default = shell stable defaultPostgres;
          msrv = shell msrvToolchain defaultPostgres;
          conformance = conformanceShell;
        };
    in
    {
      devShells = forAllSystems shellsFor;

      # `nix flake check` builds each development shell, but not the shell of the conformance job.
      # That job is not a check of a pull request (QA-16), and the build of the suite is long.
      checks = forAllSystems (system: removeAttrs (shellsFor system) [ "conformance" ]);

      formatter = forAllSystems (system: nixpkgs.legacyPackages.${system}.nixfmt);
    };
}
