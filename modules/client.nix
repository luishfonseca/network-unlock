{
  config,
  lib,
  pkgs,
  ...
}: let
  cfg = config.networkUnlock.client;
in {
  options.networkUnlock.client = with lib; {
    enable = mkEnableOption "network unlock client";
    package = mkOption {
      type = types.package;
      default = pkgs.callPackage ../. {};
      description = "network-unlock package.";
    };
    units = mkOption {
      type = types.listOf types.str;
      default = [];
      example = ["nebula.service"];
      description = "Systemd units needed for internal network connectivity.";
    };
    server = mkOption {
      type = types.str;
      example = "sirius.mesh";
      description = "Internal hostname or IP address of the network-unlock server.";
    };
    registerPort = mkOption {
      type = types.port;
      default = 9744;
      description = "Port for internal plain-HTTP registration requests.";
    };
    unlockPort = mkOption {
      type = types.port;
      default = 9745;
      description = "Port for public mTLS unlock requests.";
    };
    luks = {
      crypt = mkOption {
        type = types.str;
        example = "root_crypt";
        description = "Device to unlock. Must match the name under /dev/mapper.";
      };
      key = mkOption {
        type = types.str;
        example = "/recovery/root.key";
        description = "Management key. Must be on encrypted volume.";
      };
      slot = mkOption {
        type = types.int;
        default = 7;
        description = "Slot to enroll the ephemeral key to.";
      };
    };
  };

  config = lib.mkIf cfg.enable {
    assertions = [
      {
        assertion = config.boot.initrd.systemd.network.enable;
        message = "Network unlock requires systemd network in initrd.";
      }
      {
        assertion = config.boot.initrd.systemd.network.networks != {};
        message = "Network unlock requires at least one network configured.";
      }
    ];

    systemd.services = {
      # ExecStart=cleanup, ExecStop=prepare looks backwards but is intentional:
      # on boot (start), we clean up the ephemeral key that was just used.
      # On shutdown (stop), we prepare credentials for the *next* boot.
      # RemainAfterExit keeps the unit "active" in between so stop runs on shutdown.
      network-unlock-prepare = {
        wantedBy = ["multi-user.target"];
        wants = cfg.units;
        after = cfg.units;
        path = [pkgs.cryptsetup];
        unitConfig.RequiresMountsFor = ["/boot" (builtins.dirOf cfg.luks.key)];
        serviceConfig = {
          Type = "oneshot";
          RemainAfterExit = true;
          ExecStart = lib.concatStringsSep " " [
            "${cfg.package}/bin/network-unlock cleanup"
            "--luks-crypt /dev/mapper/${cfg.luks.crypt}"
            "--luks-key ${cfg.luks.key}"
            "--luks-slot ${toString cfg.luks.slot}"
          ];
          ExecStop = lib.concatStringsSep " " [
            "${cfg.package}/bin/network-unlock prepare"
            "--server ${cfg.server}"
            "--register-port ${toString cfg.registerPort}"
            "--luks-crypt /dev/mapper/${cfg.luks.crypt}"
            "--luks-key ${cfg.luks.key}"
            "--luks-slot ${toString cfg.luks.slot}"
          ];
        };
      };
    };

    fileSystems."/boot".neededForBoot = true;

    boot.initrd = let
      keyFile = "/run/unlock/fifo";
    in {
      luks.devices.${cfg.luks.crypt} = {
        inherit keyFile;
      };

      systemd = {
        network.wait-online.anyInterface = true;
        initrdBin = [cfg.package];

        services.network-unlock = {
          before = ["systemd-cryptsetup@${cfg.luks.crypt}.service"];
          wants = ["systemd-networkd-wait-online.service"];
          after = ["systemd-networkd-wait-online.service"];
          wantedBy = ["initrd.target"];
          unitConfig = {
            DefaultDependencies = false;
            RequiresMountsFor = "/sysroot/boot";
          };
          serviceConfig = {
            Type = "notify";
            ExecStart = lib.concatStringsSep " " [
              "${cfg.package}/bin/network-unlock unlock"
              "--unlock-port ${toString cfg.unlockPort}"
              "--fifo ${keyFile}"
            ];
          };
        };
      };
    };
  };
}
