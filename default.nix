{
  system ? builtins.currentSystem,
  pkgs ? import (import ./inputs.nix).nixpkgs { inherit system; },
}:

let
  inherit (pkgs) lib;
in
pkgs.buildGoModule (finalAttrs: {
  name = "masq";

  __structuredAttrs = true;
  strictDeps = true;

  src = lib.fileset.toSource {
    root = ./.;
    fileset = lib.fileset.unions [
      ./cmd
      ./internal
      ./go.mod
      ./go.sum
    ];
  };

  vendorHash = lib.fileContents ./go.mod.sri;

  ldflags = [
    "-s"
    "-w"
  ];

  meta = {
    description = "Full-mesh IP overlay over QUIC using MASQUE CONNECT-IP";
    homepage = "https://github.com/rebmit/masq";
    license = lib.licenses.mit;
    maintainers = with lib.maintainers; [ rebmit ];
    mainProgram = "masq";
  };
})
