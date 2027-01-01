{
  lib,
  stdenv,
  rustPlatform,
  nukeReferences,
  src,
  binName,
  doCheck ? false,
  staticRust ? false,
}:

let
  targetEnv = lib.toUpper (
    builtins.replaceStrings [ "-" ] [ "_" ] stdenv.hostPlatform.rust.rustcTarget
  );
in
rustPlatform.buildRustPackage {
  pname = binName;
  version = "0.1.0";

  inherit src doCheck;
  cargoLock.lockFile = src + "/Cargo.lock";

  cargoBuildFlags = [
    "--bin"
    binName
  ];

  nativeBuildInputs = lib.optionals staticRust [ nukeReferences ];

  env = lib.optionalAttrs staticRust {
    "CARGO_TARGET_${targetEnv}_RUSTFLAGS" = "-C target-feature=+crt-static -C link-arg=-static";
  };

  postFixup = lib.optionalString staticRust ''
    nuke-refs "$out/bin/${binName}"
    if "${stdenv.cc.bintools.bintools}/bin/${stdenv.cc.targetPrefix}readelf" -l "$out/bin/${binName}" | grep -q INTERP; then
      echo "ERROR: ${binName} still contains a dynamic PT_INTERP header" >&2
      exit 1
    fi
  '';

  meta = {
    description = "libreUFI ${binName}";
    mainProgram = binName;
    license = with lib.licenses; [
      mit
      asl20
    ];
    platforms = lib.platforms.unix;
  };
}
