gtest_main_dep = dependency('gtest', main: true, fallback: ['gtest', 'gtest_main_dep'])
gtest = declare_dependency(
  dependencies: [gtest_main_dep],
  #compile_args: gtest_compile_args,
)

test_sources = []

if crypto_dep.found()
  test_sources += 'TestBignumSerializer.cxx'
endif

if libdecaf.found()
  test_sources += 'TestCurve448Kex.cxx'
endif

test(
  'TestLukko',
  executable(
    'TestLukko',
    test_sources,
    'TestKeys.cxx',
    'TestKexSignature.cxx',
    'TestAuthorizedKeys.cxx',
    'TestOptionsRequest.cxx',
    '../src/OptionsRequest.cxx',
    'TestWriteBignum2.cxx',
    'TestCommitBignum2.cxx',
    'TestInitialKex.cxx',
    include_directories: inc,
    dependencies: [
      gtest,
      ssh_dep,
      key_dep,
      memory_dep,
    ],
  ),
)
