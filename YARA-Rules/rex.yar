import "pe"
rule Go_Malware_RAT_Ransomware
{
    meta:
        author = "Aziz Mirichkou"
        description = "Detects Go malware based on presence of core runtime, crypto/tls, reflect, and net/http symbols"
        date = "2025-07-01"
        version = "1.0"
        reference = "User-provided Go runtime & crypto/tls symbols analysis"

    strings:
        // crypto/tls related
        $tls_Conn_readRecord = "crypto/tls.(*Conn).readRecord" ascii fullword
        $tls_Conn_sendAlert = "crypto/tls.(*Conn).sendAlert" ascii fullword
        $tls_clientHandshakeState_doFullHandshake = "crypto/tls.(*clientHandshakeState).doFullHandshake" ascii fullword
        $tls_serverHandshakeState_doFullHandshake = "crypto/tls.(*serverHandshakeState).doFullHandshake" ascii fullword

        // reflect package symbols (reflection usage in Go)
        $reflect_funcTypeFixed64_MethodByName = "reflect.(*funcTypeFixed64).MethodByName" ascii fullword
        $reflect_funcTypeFixed128_NumMethod = "reflect.(*funcTypeFixed128).NumMethod" ascii fullword
        $reflect_methodValueCall = "reflect.methodValueCall" ascii fullword

        // runtime internals (GC, goroutine, syscalls)
        $runtime_gopanic = "runtime.gopanic" ascii fullword
        $runtime_entersyscall = "runtime.entersyscall" ascii fullword
        $runtime_exitsyscall = "runtime.exitsyscall" ascii fullword
        $runtime_gosched = "runtime.Gosched" ascii fullword
        $runtime_gcInstallStackBarrier = "runtime.gcInstallStackBarrier" ascii fullword
        $runtime_netpoll = "runtime.netpoll" ascii fullword

        // net/http internals (HTTP client/server)
        $net_http_Transport_getConn = "net/http.(*Transport).getConn" ascii fullword
        $net_http_http2Framer_readMetaFrame = "net/http.(*http2Framer).readMetaFrame" ascii fullword
        $net_http_http2ConfigureServer = "net/http.http2ConfigureServer" ascii fullword

    condition:
        // require at least 3 of these groups to appear
        (  
            // at least one TLS symbol
            any of ($tls_Conn_readRecord, $tls_Conn_sendAlert, $tls_clientHandshakeState_doFullHandshake, $tls_serverHandshakeState_doFullHandshake)
        ) and
        (
            // at least one reflect symbol
            any of ($reflect_funcTypeFixed64_MethodByName, $reflect_funcTypeFixed128_NumMethod, $reflect_methodValueCall)
        ) and
        (
            // at least two runtime symbols
            2 of ($runtime_gopanic, $runtime_entersyscall, $runtime_exitsyscall, $runtime_gosched, $runtime_gcInstallStackBarrier, $runtime_netpoll)
        ) and
        (
            // optional net/http symbols or no net/http
            0 or
            any of ($net_http_Transport_getConn, $net_http_http2Framer_readMetaFrame, $net_http_http2ConfigureServer)
        )
}