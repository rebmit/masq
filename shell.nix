{
  system ? builtins.currentSystem,
  pkgs ? import (import ./inputs.nix).nixpkgs { inherit system; },
}:

pkgs.mkShell {
  inputsFrom = [ (import ./. { inherit pkgs; }) ];
}
