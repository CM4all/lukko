Lukko
=====

*Lukko* is a SSH server.

For more information, `read the manual
<https://lukko.readthedocs.io/en/latest/>`__ in the ``doc`` directory.


Building Lukko
--------------

You need:

- Linux kernel 5.12 or later
- a C++23 compliant compiler
- `Meson 1.2 <http://mesonbuild.com/>`__ and `Ninja <https://ninja-build.org/>`__
- `libfmt <https://fmt.dev/>`__
- `libsodium <https://www.libsodium.org/>`__

Optional dependencies:

- `Avahi <https://www.avahi.org/>`__ for Zeroconf support
- `systemd <https://www.freedesktop.org/wiki/Software/systemd/>`__
- `OpenSSL 3.5 <https://www.openssl.org/>`__ for ECDSA, RSA, ML-DSA support
- `libdecaf <https://sourceforge.net/projects/ed448goldilocks/>`__
  for ``ssh-ed448`` and ``curve448-sha512`` support
- `libmd <https://www.hadrons.org/software/libmd/>`__ for SHA2-384
  digest support (needed for ``ecdsa-sha2-nistp384`` and
  ``ssh-mldsa87-p384``)
- `libcap2 <https://sites.google.com/site/fullycapable/>`__ for
  dropping unnecessary Linux capabilities
- `libseccomp <https://github.com/seccomp/libseccomp>`__ for system
  call filter support

Get the source code::

 git clone --recursive https://github.com/CM4all/lukko.git

Run ``meson``::

 meson setup output

Compile and install::

 ninja -C output
 ninja -C output install
