libssh_sources = []

if ssh_openssl_dep.found()
  libssh_sources += [
    'KexECDH.cxx',
  ]
endif

if libdecaf.found()
  libssh_sources += 'KexCurve448.cxx'
endif

libssh = static_library(
  'ssh',
  libssh_sources,
  'Input.cxx',
  'Output.cxx',
  'Connection.cxx',
  'GSupport.cxx',
  'CSupport.cxx',
  'Channel.cxx',
  'BufferedChannel.cxx',
  'KexFactory.cxx',
  'Curve25519.cxx',
  'KexCurve25519.cxx',
  'KexMlkem768X25519.cxx',
  'KexHash.cxx',
  'KexSignature.cxx',
  'KexProposal.cxx',
  'KexState.cxx',
  'Serializer.cxx',
  'SimpleHostKeyChooser.cxx',
  'SimpleHostKeyVerifier.cxx',
  'TerminalMode.cxx',
  'EarlyDisconnect.cxx',
  'UserAuthClient.cxx',
  'UserAuthServer.cxx',
  include_directories: inc,
  dependencies: [
    cipher_dep,
    key_dep,
    sodium_dep,
    libdecaf,
    crypto_dep,
    event_net_dep,
    memory_dep,
    thread_pool_dep,
    system_dep,
    util_dep,
  ],
)

ssh_dep = declare_dependency(
  link_with: libssh,
  dependencies: [
    event_net_dep,
  ],
)
