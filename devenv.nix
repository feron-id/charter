{ pkgs, ... }:
{
  packages = [
    pkgs.just
    pkgs.libargon2
    pkgs.openssl
  ];

  languages.rust = {
    enable = true;
    channel = "stable";
  };

  services.redis = {
    enable = true;
  };
}
