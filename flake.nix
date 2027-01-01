{
  description = "libreUFI: pure-source Nix-built OpenWrt AP firmware with OpenSSH 10.6p2, libreufid, UniFi compatibility, CLI, MCP, and lightweight controller";

  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/23bf3288d87fd6d46b0f2ef6e7050b770839f5d6";
  };

  outputs =
    { self, nixpkgs }:
    let
      lib = nixpkgs.lib;
      systems = [
        "aarch64-darwin"
        "x86_64-linux"
        "aarch64-linux"
      ];
      forAllSystems = lib.genAttrs systems;

      rustSrc = lib.fileset.toSource {
        root = ./.;
        fileset = lib.fileset.unions [
          ./Cargo.toml
          ./Cargo.lock
          ./crates
        ];
      };

      mkPkgs = system: import nixpkgs { inherit system; };

      mkNativePackages =
        system:
        let
          pkgs = mkPkgs system;
        in
        {
          libreufi = pkgs.callPackage ./nix/libreufi-rust.nix {
            src = rustSrc;
            binName = "libreufi";
            doCheck = false;
          };
          libreufid = pkgs.callPackage ./nix/libreufi-rust.nix {
            src = rustSrc;
            binName = "libreufid";
            doCheck = false;
          };
        };

      pkgsX86 = mkPkgs "x86_64-linux";
      nativeX86 = mkNativePackages "x86_64-linux";

      libreufidStaticAarch64 =
        pkgsX86.pkgsCross.aarch64-multiplatform-musl.callPackage ./nix/libreufi-rust.nix
          {
            src = rustSrc;
            binName = "libreufid";
            staticRust = true;
          };

      libreufidStaticArmv7l = pkgsX86.pkgsCross.muslpi.callPackage ./nix/libreufi-rust.nix {
        src = rustSrc;
        binName = "libreufid";
        staticRust = true;
      };

      pkgsMips = import nixpkgs {
        localSystem = "x86_64-linux";
        crossSystem = {
          config = "mips-unknown-linux-musl";
          gcc = {
            arch = "mips32r2";
            float = "soft";
          };
        };
      };

      libreufidStaticMips = pkgsMips.callPackage ./nix/libreufi-rust.nix {
        src = rustSrc;
        binName = "libreufid";
        staticRust = true;
      };

      opensshStaticAarch64 =
        pkgsX86.pkgsCross.aarch64-multiplatform-musl.pkgsStatic.callPackage ./nix/openssh-embedded.nix
          { };

      opensshStaticArmv7l =
        pkgsX86.pkgsCross.muslpi.pkgsStatic.callPackage ./nix/openssh-embedded.nix
          { };

      opensshStaticMips = pkgsMips.pkgsStatic.callPackage ./nix/openssh-embedded.nix { };

      opensshStaticX86 = pkgsX86.pkgsStatic.callPackage ./nix/openssh-embedded.nix { };

      mkOpenwrtApFirmware =
        {
          model,
          siteJson ? null,
          deviceName ? model,
          baseImageOverride ? null,
        }:
        let
          targetArch = (import ./nix/models/default.nix).openwrtTargets.${model}.arch or "aarch64";
        in
        pkgsX86.callPackage ./nix/mk-openwrt-ap.nix {
          libreufiNative = nativeX86.libreufi;
          libreufidStatic = if targetArch == "mips" then libreufidStaticMips else libreufidStaticAarch64;
          opensshEmbedded = if targetArch == "mips" then opensshStaticMips else opensshStaticAarch64;
          opensshEmbeddedBuild = opensshStaticX86;
          inherit
            model
            siteJson
            deviceName
            baseImageOverride
            ;
        };

      mkU7DeunifiedFirmware =
        {
          model ? "u7-pro-xg",
          stockFirmware ? null,
          siteJson ? null,
          deviceName ? (if model == "u7-pro-xgs" then "ap-u7-pro-xgs" else "ap-u7-pro-xg"),
          signingKeyDir ? null,
        }:
        pkgsX86.callPackage ./nix/mk-u7-fit.nix {
          libreufiNative = nativeX86.libreufi;
          libreufidStatic = libreufidStaticArmv7l;
          opensshEmbedded = opensshStaticArmv7l;
          opensshEmbeddedBuild = opensshStaticX86;
          inherit
            model
            stockFirmware
            siteJson
            deviceName
            signingKeyDir
            ;
        };

      u6PlusFirmware = mkOpenwrtApFirmware { model = "u6-plus"; };
      u6LrFirmware = mkOpenwrtApFirmware { model = "u6-lr-v2"; };
      u6ProFirmware = mkOpenwrtApFirmware { model = "u6-pro"; };
      uapAcMeshProFirmware = mkOpenwrtApFirmware { model = "uap-ac-mesh-pro"; };
      u7ProXgFit = mkU7DeunifiedFirmware { };

      overlay = final: _prev: {
        libreufi = (mkNativePackages final.stdenv.hostPlatform.system).libreufi;
        libreufid = (mkNativePackages final.stdenv.hostPlatform.system).libreufid;
      };

      nixosEvalCheck =
        (nixpkgs.lib.nixosSystem {
          system = "x86_64-linux";
          modules = [
            self.nixosModules.default
            {
              nixpkgs.overlays = [ self.overlays.default ];
              system.stateVersion = "25.11";
              fileSystems."/" = {
                device = "none";
                fsType = "ext4";
              };
              boot.loader.grub.enable = false;
              services.libreufi = {
                enable = true;
                controller.enable = true;
                site = {
                  site = {
                    name = "check";
                    roaming_domain = "11f1";
                    country = "DE";
                  };
                  networks.mgmt = {
                    vlan = 1;
                    management = true;
                  };
                  devices.ap-1 = {
                    role = "ap";
                    model = "u7-pro-xg";
                    host = "10.0.1.11";
                  };
                };
              };
            }
          ];
        }).config.systemd.services.libreufi-controller.serviceConfig.ExecStart;
    in
    {
      overlays.default = overlay;

      nixosModules = {
        default = ./nix/nixos-module.nix;
        libreufi = ./nix/nixos-module.nix;
      };

      darwinModules = {
        default = ./nix/darwin-module.nix;
        libreufi = ./nix/darwin-module.nix;
      };

      lib = {
        inherit mkOpenwrtApFirmware mkU7DeunifiedFirmware;
      };

      packages = forAllSystems (
        system:
        let
          nat = mkNativePackages system;
        in
        {
          default = nat.libreufi;
          inherit (nat) libreufi libreufid;
        }
        // lib.optionalAttrs (system == "x86_64-linux") {
          inherit
            libreufidStaticAarch64
            libreufidStaticArmv7l
            libreufidStaticMips
            opensshStaticAarch64
            opensshStaticArmv7l
            opensshStaticMips
            u6PlusFirmware
            u6LrFirmware
            u6ProFirmware
            uapAcMeshProFirmware
            u7ProXgFit
            ;
        }
      );

      checks = {
        aarch64-darwin = {
          libreufi = (mkNativePackages "aarch64-darwin").libreufi;
          libreufid = (mkNativePackages "aarch64-darwin").libreufid;
        };
        x86_64-linux = {
          inherit
            u6PlusFirmware
            u6LrFirmware
            u6ProFirmware
            uapAcMeshProFirmware
            u7ProXgFit
            ;
          nixosModuleEval = pkgsX86.writeText "nixos-module-eval" nixosEvalCheck;
        };
      };

      formatter = forAllSystems (system: (mkPkgs system).nixfmt);
    };
}
