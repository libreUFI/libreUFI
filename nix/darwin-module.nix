{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.libreufi;
  siteJson = pkgs.writeText "libreufi-site.json" (builtins.toJSON cfg.site);
  siteArg =
    if cfg.siteFile != null then
      cfg.siteFile
    else if cfg.site != null then
      siteJson
    else
      null;
in
{
  options.services.libreufi = {
    enable = lib.mkEnableOption "libreUFI CLI and optional controller daemon";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.libreufi;
      defaultText = lib.literalExpression "pkgs.libreufi";
      description = "The libreufi CLI/controller package.";
    };

    site = lib.mkOption {
      type = lib.types.nullOr (lib.types.attrsOf lib.types.anything);
      default = null;
      description = "Declarative libreUFI SiteConfig attribute set.";
    };

    siteFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Optional path to an existing site.toml or site.json file.";
    };

    controller = {
      enable = lib.mkEnableOption "optional 24/7 libre-controller launchd daemon";
      bind = lib.mkOption {
        type = lib.types.str;
        default = "0.0.0.0:8480";
        description = "Address and port for libreufi serve.";
      };
      stateDir = lib.mkOption {
        type = lib.types.str;
        default = "/var/lib/libreufi";
        description = "State directory for controller data.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    environment.systemPackages = [ cfg.package ];

    launchd.daemons.libreufi-controller = lib.mkIf cfg.controller.enable {
      serviceConfig = {
        Label = "org.libreufi.controller";
        ProgramArguments = [
          "${lib.getExe cfg.package}"
          "serve"
          "--bind"
          cfg.controller.bind
          "--state-dir"
          cfg.controller.stateDir
        ]
        ++ lib.optionals (siteArg != null) [
          "-f"
          "${siteArg}"
        ];
        RunAtLoad = true;
        KeepAlive = true;
      };
    };
  };
}
