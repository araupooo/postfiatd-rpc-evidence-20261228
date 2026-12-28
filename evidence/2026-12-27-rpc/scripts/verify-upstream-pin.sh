#!/bin/sh
# Verify a read-only postfiatd checkout against pinned commit 0085a1ff885d6a446369cf73a4430f75af22be55
# by file digest and anchor line. Reads text only; executes no upstream code.
set -u
UP="${1:?usage: verify-upstream-pin.sh /path/to/postfiatd-checkout}"
fail=0
check_file() {
  got=$(sha256sum "$UP/$1" 2>/dev/null | cut -d' ' -f1)
  if [ "$got" = "$2" ]; then echo "PASS file $1"; else echo "FAIL file $1 got=$got"; fail=1; fi
}
check_anchor() {
  line=$(sed -n "${2}p" "$UP/$1" 2>/dev/null)
  case "$line" in *"$3"*) echo "PASS anchor $1:$2";; *) echo "FAIL anchor $1:$2: $line"; fail=1;; esac
}
check_file "src/xrpld/rpc/RPCHandler.h" "670163099a8b5e0d5192d08cf071beeaa2526193d22b7feda4e454b47f2e9026"
check_file "src/xrpld/rpc/detail/RPCHandler.cpp" "76959fe95c4cd7a0ebc497d23a4f78135d8562b96eeb2afa17029b27189517c3"
check_file "src/xrpld/rpc/Role.h" "2bc01fd8440856cc7450125394a63a584e8404eb67cc0b99b163b16d7ea87263"
check_file "src/xrpld/rpc/detail/Role.cpp" "6540193a1818815a049ebb12f44e9a51d71553d75c89761f268d423b0a116d4b"
check_file "src/xrpld/rpc/detail/Handler.h" "913065c4e2a5fbadc02b18a546d8594f56583918bc8f42863768fb068efb485e"
check_file "src/xrpld/rpc/detail/Handler.cpp" "fa498f7b2af8e346b89d21edd6b82298174b4faab1c54fb47d2b95214d8b38fb"
check_file "src/xrpld/rpc/detail/ServerHandler.cpp" "03f278a0fc8758456f4aabbf7bb4f4de6e2daa63d8ced7755f29e5beaccc52dd"
check_file "src/xrpld/rpc/Context.h" "31aa86e5a72b8599940b5042c9b2be171a0190bd5e8126148909588f3d2b7175"
check_file "include/xrpl/protocol/ApiVersion.h" "4c063ebe18aff3a9b45c16e0b7b24e61c113bb6b1df66b60b7721dfa0fe0fdbb"
check_file "src/xrpld/rpc/detail/Tuning.h" "b6144dab35d2d04baaa73108c0d5eb26b33b84906565422d9f4d8e622dc806dd"
check_file "src/xrpld/rpc/handlers/LedgerHandler.h" "6b26a18a865b2efd58f90f8c2236c84ad7ecd15f1fa255ffd32146776e25e8ec"
check_file "src/xrpld/rpc/handlers/Version.h" "ffbea390368e008ce647e9ba26a2e6ae68f6db7f6f723661d152a5fd8ab53b1f"
check_anchor "src/xrpld/rpc/RPCHandler.h" 33 "doCommand(RPC::JsonContext&, Json::Value&);"
check_anchor "src/xrpld/rpc/RPCHandler.h" 36 "roleRequired(unsigned int version, bool betaEnabled, std::string const& method);"
check_anchor "src/xrpld/rpc/Role.h" 44 "enum class Role { GUEST, USER, IDENTIFIED, ADMIN, PROXY, FORBID };"
check_anchor "src/xrpld/rpc/detail/Role.cpp" 102 "if (isAdmin(port, params, remoteIp.address()))"
check_anchor "src/xrpld/rpc/detail/Role.cpp" 106 "return Role::FORBID;"
check_anchor "src/xrpld/rpc/detail/Role.cpp" 127 "return role == Role::ADMIN || role == Role::IDENTIFIED;"
check_anchor "src/xrpld/rpc/detail/Handler.h" 38 "enum Condition {"
check_anchor "src/xrpld/rpc/detail/Handler.h" 85 "return rpcAMENDMENT_BLOCKED;"
check_anchor "src/xrpld/rpc/detail/Handler.cpp" 83 "Handler const handlerArray[]{"
check_anchor "src/xrpld/rpc/detail/Handler.cpp" 248 "addHandler<LedgerHandler>();"
check_anchor "src/xrpld/rpc/detail/Handler.cpp" 261 "getHandler(unsigned version, bool betaEnabled, std::string const& name)"
check_anchor "src/xrpld/rpc/detail/RPCHandler.cpp" 139 "return rpcTOO_BUSY;"
check_anchor "src/xrpld/rpc/detail/RPCHandler.cpp" 145 "return rpcCOMMAND_MISSING;"
check_anchor "src/xrpld/rpc/detail/RPCHandler.cpp" 167 "return rpcNO_PERMISSION;"
check_anchor "src/xrpld/rpc/detail/RPCHandler.cpp" 266 "return Role::FORBID;"
check_anchor "include/xrpl/protocol/ApiVersion.h" 61 "constexpr static auto apiBetaVersion = apiVersion<3>;"
check_anchor "src/xrpld/rpc/detail/Tuning.h" 64 "static int constexpr maxJobQueueClients = 500;"
if [ "$fail" -eq 0 ]; then echo "PIN VERIFICATION PASSED"; else echo "PIN VERIFICATION FAILED"; fi
exit "$fail"
