using System;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using Microsoft.Win32.SafeHandles;

[assembly: DefaultDllImportSearchPaths(DllImportSearchPath.System32)]

namespace AntigravityDns
{
    // Windows PowerShell 5.1 has no HTTP/2 HttpClient. WinHTTP negotiates
    // HTTP/2 and can pin DNS resolution independently of SNI/certificate checks.
    public static class WindowsDoh
    {
        private const string Library = "winhttp.dll";
        private const uint NoProxy = 1, Secure = 0x00800000;
        private const uint EnableHttpProtocol = 133, Http2 = 1, ResolutionHostname = 165;
        private const uint DisableFeatures = 63, NoCookiesRedirectsOrAuth = 1 | 2 | 4;
        private const uint StatusCode = 19, ContentType = 1;

        private sealed class Handle : SafeHandleZeroOrMinusOneIsInvalid
        {
            public Handle() : base(true) { }
            protected override bool ReleaseHandle() { return WinHttpCloseHandle(handle); }
        }

        [DllImport(Library, ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern Handle WinHttpOpen(string agent, uint access, string proxy, string bypass, uint flags);
        [DllImport(Library, ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern Handle WinHttpConnect(Handle session, string name, ushort port, uint reserved);
        [DllImport(Library, ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern Handle WinHttpOpenRequest(Handle connection, string verb, string path, string version, string referer, IntPtr accepts, uint flags);
        [DllImport(Library, ExactSpelling = true, SetLastError = true)]
        private static extern bool WinHttpSetTimeouts(Handle handle, int resolve, int connect, int send, int receive);
        [DllImport(Library, ExactSpelling = true, SetLastError = true)]
        private static extern bool WinHttpSetOption(Handle handle, uint option, ref uint value, uint bytes);
        [DllImport(Library, ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool WinHttpSetOption(Handle handle, uint option, string value, uint bytes);
        [DllImport(Library, ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool WinHttpSendRequest(Handle request, string headers, uint length, IntPtr data, uint bytes, uint total, UIntPtr context);
        [DllImport(Library, ExactSpelling = true, SetLastError = true)]
        private static extern bool WinHttpReceiveResponse(Handle request, IntPtr reserved);
        [DllImport(Library, ExactSpelling = true, CharSet = CharSet.Unicode, SetLastError = true)]
        private static extern bool WinHttpQueryHeaders(Handle request, uint field, string name, StringBuilder result, ref uint size, IntPtr index);
        [DllImport(Library, ExactSpelling = true, SetLastError = true)]
        private static extern bool WinHttpReadData(Handle request, [Out] byte[] data, uint capacity, out uint bytes);
        [DllImport(Library, ExactSpelling = true)]
        private static extern bool WinHttpCloseHandle(IntPtr handle);

        private static void Check(bool ok, string operation)
        {
            if (!ok)
            {
                int code = Marshal.GetLastWin32Error();
                throw new IOException(operation + " failed (" + code + ").", new Win32Exception(code));
            }
        }

        private static string Header(Handle request, uint field)
        {
            var text = new StringBuilder(256);
            uint size = (uint)text.Capacity * 2;
            Check(WinHttpQueryHeaders(request, field, null, text, ref size, IntPtr.Zero), "Read HTTP header");
            return text.ToString();
        }

        public static byte[] Query(string resolverName, string server, string encodedDnsQuestion)
        {
            int status;
            return Request(resolverName, server, "/dns-query?dns=" + encodedDnsQuestion, false, out status);
        }

        public static int CheckHttps(string dnsName, string address)
        {
            int status;
            Request(dnsName, address, "/", true, out status);
            return status;
        }

        private static byte[] Request(string dnsName, string address, string path, bool head, out int status)
        {
            // These GET/HEAD probes are idempotent. A busy gateway can drop
            // one connection; retry only timeouts or interrupted connections.
            try { return RequestOnce(dnsName, address, path, head, out status); }
            catch (IOException error)
            {
                var native = error.InnerException as Win32Exception;
                if (native == null || (native.NativeErrorCode != 12002 && native.NativeErrorCode != 12030))
                    throw;
            }
            return RequestOnce(dnsName, address, path, head, out status);
        }

        private static byte[] RequestOnce(string dnsName, string address, string path, bool head, out int status)
        {
            using (var session = WinHttpOpen("AntigravityDns/1", NoProxy, null, null, 0))
            {
                Check(!session.IsInvalid, "Open WinHTTP");
                uint http2 = Http2;
                Check(WinHttpSetOption(session, EnableHttpProtocol, ref http2, 4), "Enable HTTP/2");
                Check(WinHttpSetTimeouts(session, 3000, 5000, 5000, 5000), "Set timeouts");
                using (var connection = WinHttpConnect(session, dnsName, 443, 0))
                {
                    Check(!connection.IsInvalid, "Prepare connection");
                    using (var request = WinHttpOpenRequest(connection, head ? "HEAD" : "GET", path,
                        null, null, IntPtr.Zero, Secure))
                    {
                        Check(!request.IsInvalid, "Open HTTPS request");
                        uint disabled = NoCookiesRedirectsOrAuth;
                        Check(WinHttpSetOption(request, DisableFeatures, ref disabled, 4), "Disable redirects and credentials");
                        Check(WinHttpSetOption(request, ResolutionHostname, address, (uint)(address.Length * 2)), "Select connection address");
                        string accept = head ? "Accept: */*\r\n" : "Accept: application/dns-message\r\n";
                        Check(WinHttpSendRequest(request, accept, (uint)accept.Length, IntPtr.Zero, 0, 0, UIntPtr.Zero), "Connect, negotiate TLS and send");
                        Check(WinHttpReceiveResponse(request, IntPtr.Zero), "Receive HTTPS response headers");
                        if (!int.TryParse(Header(request, StatusCode), out status) || status < 100 || status > 599)
                            throw new IOException("Invalid HTTP status.");
                        if (head) return new byte[0];
                        if (status != 200) throw new IOException("DoH server returned HTTP " + status + ".");
                        string mediaType = Header(request, ContentType).Split(';')[0].Trim();
                        if (!mediaType.Equals("application/dns-message", StringComparison.OrdinalIgnoreCase))
                            throw new IOException("Unexpected DoH response format.");
                        byte[] buffer = new byte[8192];
                        var clock = Stopwatch.StartNew();
                        using (var body = new MemoryStream())
                        {
                            while (clock.ElapsedMilliseconds < 6000)
                            {
                                uint read;
                                Check(WinHttpReadData(request, buffer, (uint)buffer.Length, out read), "Read DNS response body");
                                if (read == 0) return body.ToArray();
                                if (body.Length + read > 65535) throw new IOException("Oversized DNS response.");
                                body.Write(buffer, 0, (int)read);
                            }
                            throw new TimeoutException("DNS response exceeded the time limit.");
                        }
                    }
                }
            }
        }
    }
}
