{ pkgs, ... }:
{
  packages = [ pkgs.just ];

  languages.rust = {
    enable = true;
    channel = "stable";
  };

  services.redis = {
    enable = true;
  };

  services.postgres = {
    enable = true;
    listen_addresses = "127.0.0.1";
    initialDatabases = [{
      name = "charter";
      user = "charter";
      pass = "charter";
    }];
  };
}
