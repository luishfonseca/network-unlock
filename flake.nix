{
  inputs = {
    nixpkgs.url = "github:nixos/nixpkgs/nixos-unstable";
    systems.url = "github:nix-systems/default";
  };

  outputs = {...} @ inputs: let
    eachSystem = inputs.nixpkgs.lib.genAttrs (import inputs.systems);
    pkgs = eachSystem (system: import inputs.nixpkgs {inherit system;});
    package = pkgs: pkgs.callPackage ./. {};
  in {
    packages = eachSystem (system: rec {
      networkUnlock = package pkgs.${system};
      default = networkUnlock;
    });

    legacyPackages = eachSystem (system: {
      networkUnlock = package pkgs.${system};
    });

    overlays = rec {
      networkUnlock = _final: prev: {
        networkUnlock = package prev;
      };
      default = networkUnlock;
    };

    nixosModules = rec {
      server = ./modules/server.nix;
      client = ./modules/client.nix;
      networkUnlock = {imports = [server client];};
      default = networkUnlock;
    };

    formatter = eachSystem (system: pkgs.${system}.alejandra);
  };
}
