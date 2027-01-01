{
  config,
  lib,
  pkgs,
  ...
}:

let
  cfg = config.services.libreufi;
  siteJson = pkgs.writeText "libreufi-site.json" (builtins.toJSON cfg.site);
  validatedSite =
    if cfg.siteFile != null then
      cfg.siteFile
    else if cfg.site != null then
      pkgs.runCommand "libreufi-site-validated.json" { } ''
        ${lib.getExe cfg.package} validate -f ${siteJson} --json
        cp ${siteJson} "$out"
      ''
    else
      null;
in
{
  options.services.libreufi = {
    enable = lib.mkEnableOption "libreUFI unified network management and optional controller";

    package = lib.mkOption {
      type = lib.types.package;
      default = pkgs.libreufi;
      defaultText = lib.literalExpression "pkgs.libreufi";
      description = "The libreufi CLI/controller package.";
    };

    site = lib.mkOption {
      type = lib.types.nullOr (lib.types.attrsOf lib.types.anything);
      default = null;
      description = "Declarative libreUFI SiteConfig attribute set (matches site.toml schema).";
    };

    siteFile = lib.mkOption {
      type = lib.types.nullOr lib.types.path;
      default = null;
      description = "Optional path to an existing site.toml or site.json file.";
    };

    controller = {
      enable = lib.mkEnableOption "optional 24/7 libre-controller (libreufi serve)";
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

    systemd.services.libreufi-controller = lib.mkIf cfg.controller.enable {
      description = "libreUFI lightweight controller (REST, zero-CDN Web UI, Prometheus /metrics)";
      wantedBy = [ "multi-user.target" ];
      after = [ "network-online.target" ];
      wants = [ "network-online.target" ];
      serviceConfig = {
        ExecStart = lib.concatStringsSep " " (
          [
            "${lib.getExe cfg.package}"
            "serve"
            "--bind"
            cfg.controller.bind
            "--state-dir"
            cfg.controller.stateDir
          ]
          ++ lib.optionals (validatedSite != null) [
            "-f"
            "${validatedSite}"
          ]
        );
        DynamicUser = true;
        StateDirectory = "libreufi";
        Restart = "on-failure";
        RestartSec = "5s";
        NoNewPrivileges = true;
        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateTmp = true;
        RestrictSUIDSGID = true;
        LockPersonality = true;
      };
    };
  };
}
