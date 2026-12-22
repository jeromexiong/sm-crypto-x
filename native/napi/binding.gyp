{
  'variables': {
    'module-root-dir%': '<!(node -p "require(\'path\').resolve(\'.\')")',
    'rust-target%': '<!(node -p "process.env.SMX_RUST_TARGET || \'aarch64-linux-android\'")',
    'rust-root%': '<!(node -p "require(\'path\').resolve(\'..\', \'rust\')")',
  },
  'targets': [
    {
      'target_name': 'UasmSmCryptoX',
      'type': 'shared_library',
      'sources': ['napi_binding.cc'],
      'include_dirs': ['.'],
      'cflags_cc': ['-std=c++17', '-fno-exceptions'],
      'conditions': [
        ['OS == "android"', {
          'libraries': [
            '<(rust-root)/target/<(rust-target)/release/libsm_crypto_core.a',
            '-lc++_shared',
          ],
          'ldflags': ['-Wl,--unresolved-symbols=ignore-all', '-nostdlib++'],
        }],
        ['OS == "ios"', {
          'mac_bundle': 1,
          'xcode_settings': {
            'PRODUCT_BUNDLE_IDENTIFIER': 'uts.sdk.modules.smCryptoX',
            'CURRENT_PROJECT_VERSION': '1',
            'MARKETING_VERSION': '1.0.0',
            'OTHER_LDFLAGS': ['-Wl,-undefined,dynamic_lookup', '-force_load', '$(SRCROOT)/../../rust-out/ios/$(PLATFORM_NAME)/$(CURRENT_ARCH)/libsm_crypto_core.a'],
          },
        }],
        ['OS == "harmony"', {
          # 绑定源码按 ArkTS / JSVM 双运行时各编译一次，Rust 核心只链接一次
          'jsvm_sources': ['napi_binding.cc'],
          'libraries': [
            '<(rust-root)/target/<(rust-target)/release/libsm_crypto_core.a',
            '-lace_napi.z',
          ],
          'conditions': [
            ['harmony_runtime == "dual"', {
              'ldflags!': ['-Wl,--unresolved-symbols=ignore-all'],
              'ldflags': ['-Wl,--no-undefined'],
            }],
          ],
        }],
        ['OS != "win"', { 'cflags': ['-fvisibility=hidden'] }],
      ],
    },
  ],
}
