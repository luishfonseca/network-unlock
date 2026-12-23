{
  config,
  pkgs,
  lib,
  ...
}: let
  cfg = config.networkUnlock.server;
in {
  options.networkUnlock.server = with lib; {
    enable = mkEnableOption "network unlock server.";
    package = mkOption {
      type = types.package;
      default = pkgs.callPackage ../. {};
      description = "network-unlock package.";
    };
    ttl = mkOption {
      type = types.int;
      default = 300;
    };
    bind = mkOption {
      type = types.str;
      description = "Internal mesh IP address to listen for registration requests.";
    };
    registerPort = mkOption {
      type = types.port;
      default = 9744;
      description = "Port for internal plain-HTTP registration requests.";
    };
    unlockPort = mkOption {
      type = types.port;
      default = 9745;
      description = "Port for public mTLS unlock requests (listens on [::]).";
    };
    openFirewall = mkEnableOption "open the public unlock firewall port.";
  };

  config = lib.mkIf cfg.enable {
    # Only expose the public mTLS unlock port; register stays strictly on the internal mesh.
    networking.firewall.allowedTCPPorts = lib.mkIf cfg.openFirewall [cfg.unlockPort];

    systemd.services.network-unlock = {
      wantedBy = ["multi-user.target"];
      wants = ["network.target"];
      after = ["network.target"];
      serviceConfig = {
        DynamicUser = true;

        # Needed to freebind
        AmbientCapabilities = "cap_net_raw";
        CapabilityBoundingSet = "cap_net_raw";

        ProtectSystem = "strict";
        ProtectHome = true;
        PrivateDevices = true;
        PrivateTmp = true;
        NoNewPrivileges = true;
        MemoryDenyWriteExecute = true;
        RestrictNamespaces = true;

        ExecStart = lib.concatStringsSep " " [
          "${cfg.package}/bin/network-unlock serve"
          "--bind ${cfg.bind}"
          "--register-port ${toString cfg.registerPort}"
          "--unlock-port ${toString cfg.unlockPort}"
          "--ttl ${toString cfg.ttl}s"
        ];
        Restart = "on-failure";
      };
    };
  };
}
