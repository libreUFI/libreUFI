{
  lib,
  stdenv,
  openssh,
  nukeReferences,
}:

# Pure-source static OpenSSH 10.6p2 tailored for OpenWrt/embedded SquashFS targets:
# zero PAM/Kerberos/ldns/FIDO, runtime paths point directly to /usr/libexec and /etc/ssh
# so the resulting binaries contain zero /nix/store references.
(openssh.override {
  withKerberos = false;
  withLdns = false;
  withPAM = false;
  withSecurityKey = false;
  withFIDO = false;
  etcDir = "/etc/ssh";
}).overrideAttrs
  (old: {
    pname = "openssh-embedded";
    outputs = [ "out" ];
    nativeBuildInputs = (old.nativeBuildInputs or [ ]) ++ [ nukeReferences ];
    stripDebugList = [
      "usr/bin"
      "usr/sbin"
      "usr/libexec"
    ];
    env = (old.env or { }) // {
      NIX_CFLAGS_COMPILE = "${
        (old.env or { }).NIX_CFLAGS_COMPILE or ""
      } -Os -ffunction-sections -fdata-sections";
      NIX_LDFLAGS = "${(old.env or { }).NIX_LDFLAGS or ""} --gc-sections";
    };
    configureFlags =
      (lib.filter (
        f:
        !(
          lib.hasPrefix "--prefix=" f
          || lib.hasPrefix "--bindir=" f
          || lib.hasPrefix "--sbindir=" f
          || lib.hasPrefix "--libexecdir=" f
          || lib.hasPrefix "--sysconfdir=" f
          || lib.hasPrefix "--localstatedir=" f
          || lib.hasPrefix "--with-privsep-path=" f
          || f == "--with-libedit=yes"
        )
      ) (old.configureFlags or [ ]))
      ++ [
        "--prefix=/usr"
        "--bindir=/usr/bin"
        "--sbindir=/usr/sbin"
        "--sysconfdir=/etc/ssh"
        "--libexecdir=/usr/libexec"
        "--localstatedir=/var"
        "--with-privsep-path=/var/empty"
        "--with-privsep-user=sshd"
        "--without-libedit"
      ];

    installFlags = [
      "DESTDIR=${placeholder "out"}"
      "sysconfdir=/etc/ssh"
    ];
    installTargets = [ "install-nokeys" ];
    postInstall = ''
      rm -rf "$out/usr/share" "$out/etc/ssh" \
        "$out/usr/bin/ssh" "$out/usr/bin/scp" "$out/usr/bin/sftp" \
        "$out/usr/bin/ssh-add" "$out/usr/bin/ssh-agent" "$out/usr/bin/ssh-keyscan" \
        "$out/usr/libexec/ssh-keysign" "$out/usr/libexec/ssh-pkcs11-helper" "$out/usr/libexec/ssh-sk-helper"
    '';
    postFixup = (old.postFixup or "") + ''
      find "$out/usr" -type f -exec "${stdenv.cc.bintools.bintools}/bin/${stdenv.cc.targetPrefix}strip" --strip-all '{}' +
      find "$out/usr" -type f -exec nuke-refs '{}' +
    '';
    doCheck = false;
    doInstallCheck = false;
  })
