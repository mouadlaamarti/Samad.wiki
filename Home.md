using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Linq;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace EIMA.Security.Addin
{
    /// <summary>
    /// Lit les certificats directement sur les cartes à puce visibles dans la session, SANS passer
    /// par le magasin CurrentUser\My :
    ///  - laptop : carte physique (son certificat est en général aussi propagé dans My) ;
    ///  - HVD sans carte physique : la seule "carte" est Windows Hello for Business (WHfB) du laptop,
    ///    redirigé par RDP sous forme de carte à puce virtuelle ("Windows Hello for Business 1").
    ///    Son certificat n'est PAS dans CurrentUser\My de l'HVD : il faut le lire sur la carte.
    ///
    /// Priorité de choix : carte physique > WHfB, puis certificat émis par une AC > auto-signé.
    /// Cible : .NET Framework 4.8.
    /// </summary>
    internal static class SmartCardCertificateReader
    {
        public const string BaseSmartCardCsp = "Microsoft Base Smart Card Crypto Provider";
        private const int PROV_RSA_FULL = 1;

        private const string WindowsHelloReaderPrefix = "Windows Hello for Business";

        internal sealed class CardCertificate
        {
            public string Reader;
            public bool IsWindowsHello;
            public X509Certificate2 Certificate;
        }

        private struct CspInfo
        {
            public int Type;
            public string Name;
        }

        /// <summary>
        /// Remplace FindCertificateForProvider : renvoie le certificat de l'utilisateur avec sa clé
        /// privée liée. Utiliser cert.GetRSAPrivateKey() (pas cert.PrivateKey) pour signer en RS256 ;
        /// la saisie PIN / Windows Hello se fait à l'usage (sur le laptop pour un HVD).
        /// </summary>
        public static X509Certificate2 FindAuthenticationCertificate(int providerType, string providerName)
        {
            List<CardCertificate> all = ReadCertificates(providerType, providerName);
            DateTime now = DateTime.Now;
 
            Log("Candidats : {0}", all.Count);
            foreach (CardCertificate c in all)
            {
                Log("  [{0}] {1} | émetteur {2} | clé privée liée={3} | valide={4} | auto-signé={5}",
                    c.Reader, c.Certificate.Subject, c.Certificate.Issuer, c.Certificate.HasPrivateKey,
                    c.Certificate.NotBefore <= now && now <= c.Certificate.NotAfter, IsSelfSigned(c.Certificate));
            }
 
            CardCertificate match = all
                .Where(c => c.Certificate.HasPrivateKey)
                .Where(c => c.Certificate.NotBefore <= now && now <= c.Certificate.NotAfter)
                .OrderBy(c => c.IsWindowsHello ? 1 : 0)                  // carte physique d'abord
                .ThenBy(c => IsSelfSigned(c.Certificate) ? 1 : 0)        // puis certificat d'AC
                .ThenByDescending(c => c.Certificate.NotAfter)
                .FirstOrDefault();
 
            foreach (CardCertificate c in all)
            {
                if (!ReferenceEquals(c, match))
                    c.Certificate.Dispose();
            }
 
            if (match == null)
            {
                Log("Aucun certificat retenu.");
                return null;
            }
 
            Log("Retenu : {0} | émetteur {1} | lecteur {2} | {3}",
                match.Certificate.Subject, match.Certificate.Issuer, match.Reader, match.Certificate.Thumbprint);
            return match.Certificate;
        }
 
        /// <summary>
        /// Lit tous les certificats de toutes les cartes présentes dans la session (WHfB compris).
        /// </summary>
        public static List<CardCertificate> ReadCertificates(int providerType, string providerName)
        {
            // Le CSP passé peut être celui des cartes physiques : la carte virtuelle WHfB répond
            // au Base Smart Card CSP. On essaie donc les deux.
            var providers = new List<CspInfo> { new CspInfo { Type = providerType, Name = providerName } };
            if (!string.Equals(providerName, BaseSmartCardCsp, StringComparison.OrdinalIgnoreCase))
                providers.Add(new CspInfo { Type = PROV_RSA_FULL, Name = BaseSmartCardCsp });
 
            var result = new List<CardCertificate>();
 
            foreach (string reader in ListReaders())
            {
                bool isWindowsHello = reader.StartsWith(WindowsHelloReaderPrefix, StringComparison.OrdinalIgnoreCase);
                Log("Lecteur '{0}' (WHfB={1})", reader, isWindowsHello);
 
                List<X509Certificate2> certs = ReadCertificatesFromReader(reader, providers);
                result.AddRange(certs.Select(c => new CardCertificate
                {
                    Reader = reader,
                    IsWindowsHello = isWindowsHello,
                    Certificate = c
                }));
            }
 
            return result;
        }
 
        /// <summary>
        /// Rapport texte de toutes les étapes (aucune saisie de PIN déclenchée).
        /// Exemple : File.WriteAllText(Path.Combine(Path.GetTempPath(), "smartcard-diag.txt"), SmartCardCertificateReader.Diagnose());
        /// </summary>
        public static string Diagnose()
        {
            StringBuilder previous = _report;
            _report = new StringBuilder();
            try
            {
                Log("=== Diagnostic carte à puce {0:yyyy-MM-dd HH:mm:ss} ===", DateTime.Now);
                Log("Utilisateur={0}\\{1} | SESSIONNAME={2} | Process64={3} | CLR={4} | OS={5}",
                    Environment.UserDomainName, Environment.UserName,
                    Environment.GetEnvironmentVariable("SESSIONNAME"),
                    Environment.Is64BitProcess, Environment.Version, Environment.OSVersion);
 
                Log("--- CurrentUser\\My ---");
                try
                {
                    using (var store = new X509Store(StoreName.My, StoreLocation.CurrentUser))
                    {
                        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
                        foreach (X509Certificate2 c in store.Certificates)
                        {
                            LogCertificate("  ", c);
                            c.Dispose();
                        }
                    }
                }
                catch (Exception ex)
                {
                    Log("  ERREUR {0}", Describe(ex));
                }
 
                Log("--- Lecture des cartes ---");
                X509Certificate2 chosen = null;
                try
                {
                    chosen = FindAuthenticationCertificate(PROV_RSA_FULL, BaseSmartCardCsp);
                }
                catch (Exception ex)
                {
                    Log("EXCEPTION {0}", Describe(ex));
                }
 
                if (chosen != null)
                    chosen.Dispose();
 
                return _report.ToString();
            }
            finally
            {
                _report = previous;
            }
        }
 
        // ------------------------------------------------------------------ journalisation
 
        [ThreadStatic]
        private static StringBuilder _report;
 
        private static void Log(string format, params object[] args)
        {
            string line = args.Length == 0 ? format : string.Format(format, args);
            Trace.WriteLine("SmartCard: " + line);
            if (_report != null)
                _report.AppendLine(line);
        }
 
        private static void LogCertificate(string prefix, X509Certificate2 c)
        {
            Log("{0}{1} | émetteur {2} | clé privée liée={3} | {4:yyyy-MM-dd} -> {5:yyyy-MM-dd} | {6}",
                prefix, c.Subject, c.Issuer, c.HasPrivateKey, c.NotBefore, c.NotAfter, c.Thumbprint);
        }
 
        private static string Describe(Exception ex)
        {
            var win32 = ex as Win32Exception;
            int code = win32 != null ? win32.NativeErrorCode : ex.HResult;
            return string.Format("{0} 0x{1:X8} {2}", ex.GetType().Name, code, ex.Message);
        }
 
        private static bool IsSelfSigned(X509Certificate2 cert)
        {
            return string.Equals(cert.Subject, cert.Issuer, StringComparison.OrdinalIgnoreCase);
        }
 
        // ------------------------------------------------------------------ lecteurs
 
        private static List<string> ListReaders()
        {
            var readers = new List<string>();
 
            // Contexte SCard établi dans la session courante : dans une session RDP/HVD,
            // ce sont les lecteurs redirigés depuis le laptop (dont WHfB) qui sont listés.
            IntPtr hContext;
            int rc = SCardEstablishContext(SCARD_SCOPE_USER, IntPtr.Zero, IntPtr.Zero, out hContext);
            if (rc != SCARD_S_SUCCESS)
            {
                Log("SCardEstablishContext ERREUR 0x{0:X8}", rc);
                return readers;
            }
 
            try
            {
                int length = 0;
                rc = SCardListReaders(hContext, null, null, ref length);
                if (rc == SCARD_E_NO_READERS_AVAILABLE)
                {
                    Log("Aucun lecteur visible dans cette session.");
                    return readers;
                }
                if (rc != SCARD_S_SUCCESS)
                {
                    Log("SCardListReaders ERREUR 0x{0:X8}", rc);
                    return readers;
                }
 
                var buffer = new char[length];
                rc = SCardListReaders(hContext, null, buffer, ref length);
                if (rc != SCARD_S_SUCCESS)
                {
                    Log("SCardListReaders ERREUR 0x{0:X8}", rc);
                    return readers;
                }
 
                // Multi-chaîne : "lecteur1\0lecteur2\0\0"
                readers.AddRange(new string(buffer, 0, length)
                    .Split(new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries));
                Log("Lecteurs : {0}", readers.Count == 0 ? "(aucun)" : string.Join(" ; ", readers));
            }
            finally
            {
                SCardReleaseContext(hContext);
            }
 
            return readers;
        }
 
        // ------------------------------------------------------------------ certificats d'un lecteur
 
        private static List<X509Certificate2> ReadCertificatesFromReader(string reader, List<CspInfo> providers)
        {
            foreach (CspInfo csp in providers)
            {
                try
                {
                    List<X509Certificate2> certs = ReadCertificatesFromReader(reader, csp.Type, csp.Name);
                    if (certs.Count > 0)
                        return certs;
                }
                catch (Exception ex)
                {
                    Log("  CSP '{0}' EXCEPTION {1}", csp.Name, Describe(ex));
                }
            }
 
            return new List<X509Certificate2>();
        }
 
        private static List<X509Certificate2> ReadCertificatesFromReader(string reader, int providerType, string providerName)
        {
            // "\\.\<lecteur>\" : on cible explicitement la carte de CE lecteur.
            string readerScope = @"\\.\" + reader + @"\";
 
            IntPtr hProv;
            if (!CryptAcquireContext(out hProv, readerScope, providerName, (uint)providerType,
                    CRYPT_VERIFYCONTEXT | CRYPT_SILENT))
            {
                Log("  CSP '{0}' : CryptAcquireContext ERREUR 0x{1:X8}", providerName, Marshal.GetLastWin32Error());
                return new List<X509Certificate2>();
            }
 
            try
            {
                // 1) Base Smart Card CSP / minidriver : magasin des certificats de la carte.
                List<X509Certificate2> certs = TryReadUserCertStore(hProv, providerName);
                if (certs.Count > 0)
                    return certs;
 
                // 2) Sinon : énumération des conteneurs + KP_CERTIFICATE (comme certutil -scinfo).
                return ReadByContainerEnumeration(hProv, readerScope, providerType, providerName);
            }
            finally
            {
                CryptReleaseContext(hProv, 0);
            }
        }
 
        private static List<X509Certificate2> TryReadUserCertStore(IntPtr hProv, string providerName)
        {
            var result = new List<X509Certificate2>();
 
            IntPtr hStore = IntPtr.Zero;
            int size = IntPtr.Size;
            if (!CryptGetProvParam(hProv, PP_USER_CERTSTORE, ref hStore, ref size, 0) || hStore == IntPtr.Zero)
            {
                Log("  CSP '{0}' : PP_USER_CERTSTORE ERREUR 0x{1:X8}", providerName, Marshal.GetLastWin32Error());
                return result;
            }
 
            try
            {
                // X509Store(IntPtr) duplique le handle : on peut fermer le nôtre ensuite.
                using (var store = new X509Store(hStore))
                {
                    result.AddRange(store.Certificates.Cast<X509Certificate2>());
                }
            }
            finally
            {
                CertCloseStore(hStore, 0);
            }
 
            Log("  CSP '{0}' : PP_USER_CERTSTORE -> {1} certificat(s)", providerName, result.Count);
            foreach (X509Certificate2 c in result)
                LogCertificate("    ", c);
 
            return result;
        }
 
        private static List<X509Certificate2> ReadByContainerEnumeration(
            IntPtr hReaderProv, string readerScope, int providerType, string providerName)
        {
            var result = new List<X509Certificate2>();
 
            List<string> containers = EnumerateContainers(hReaderProv, readerScope, providerName);
            Log("  CSP '{0}' : conteneurs : {1}", providerName,
                containers.Count == 0 ? "(aucun)" : string.Join(" ; ", containers));
 
            foreach (string container in containers)
            {
                IntPtr hProv;
                if (!CryptAcquireContext(out hProv, container, providerName, (uint)providerType,
                        CRYPT_VERIFYCONTEXT | CRYPT_SILENT))
                {
                    Log("    '{0}' : CryptAcquireContext ERREUR 0x{1:X8}", container, Marshal.GetLastWin32Error());
                    continue;
                }
 
                try
                {
                    foreach (uint keySpec in new[] { AT_KEYEXCHANGE, AT_SIGNATURE })
                    {
                        byte[] raw = TryGetKeyCertificate(hProv, keySpec);
                        if (raw == null)
                            continue;
 
                        var cert = new X509Certificate2(raw);
                        AttachPrivateKey(cert, container, providerName, providerType, keySpec);
                        LogCertificate("    keySpec " + keySpec + " : ", cert);
                        result.Add(cert);
                    }
                }
                finally
                {
                    CryptReleaseContext(hProv, 0);
                }
            }
 
            return result;
        }
 
        private static List<string> EnumerateContainers(IntPtr hProv, string readerScope, string providerName)
        {
            var names = new List<string>();
            var buffer = new byte[1024];
            bool first = true;
            bool fullyQualified = true;
 
            while (true)
            {
                int length = buffer.Length;
                uint flags = (first ? CRYPT_FIRST : CRYPT_NEXT) | (fullyQualified ? CRYPT_FQCN : 0u);
 
                if (!CryptGetProvParam(hProv, PP_ENUMCONTAINERS, buffer, ref length, flags))
                {
                    int error = Marshal.GetLastWin32Error();
                    if (error == ERROR_NO_MORE_ITEMS)
                        break;
                    if (first && fullyQualified && error == NTE_BAD_FLAGS)
                    {
                        fullyQualified = false; // CSP qui ne connaît pas CRYPT_FQCN
                        continue;
                    }
                    Log("  CSP '{0}' : PP_ENUMCONTAINERS ERREUR 0x{1:X8}", providerName, error);
                    break;
                }
 
                first = false;
                string name = Encoding.Default.GetString(buffer, 0, length).TrimEnd('\0');
                names.Add(name.StartsWith(@"\\.\", StringComparison.Ordinal) ? name : readerScope + name);
            }
 
            return names;
        }
 
        private static byte[] TryGetKeyCertificate(IntPtr hProv, uint keySpec)
        {
            IntPtr hKey;
            if (!CryptGetUserKey(hProv, keySpec, out hKey))
                return null;
 
            try
            {
                int length = 0;
                if (!CryptGetKeyParam(hKey, KP_CERTIFICATE, null, ref length, 0) || length == 0)
                    return null;
 
                var data = new byte[length];
                if (!CryptGetKeyParam(hKey, KP_CERTIFICATE, data, ref length, 0))
                    return null;
 
                if (length != data.Length)
                    Array.Resize(ref data, length);
 
                return data;
            }
            finally
            {
                CryptDestroyKey(hKey);
            }
        }
 
        /// <summary>
        /// Lie le certificat lu sur la carte à son conteneur de clé (ce que fait le service de
        /// propagation quand il copie le certificat dans My).
        /// </summary>
        private static void AttachPrivateKey(X509Certificate2 cert, string container, string providerName, int providerType, uint keySpec)
        {
            var info = new CRYPT_KEY_PROV_INFO
            {
                pwszContainerName = container,
                pwszProvName = providerName,
                dwProvType = (uint)providerType,
                dwFlags = 0,
                cProvParam = 0,
                rgProvParam = IntPtr.Zero,
                dwKeySpec = keySpec
            };
 
            if (!CertSetCertificateContextProperty(cert.Handle, CERT_KEY_PROV_INFO_PROP_ID, 0, ref info))
                throw new Win32Exception(Marshal.GetLastWin32Error());
        }
 
        // ------------------------------------------------------------------ P/Invoke
 
        private const uint CRYPT_VERIFYCONTEXT = 0xF0000000;
        private const uint CRYPT_SILENT = 0x00000040;
        private const uint PP_ENUMCONTAINERS = 2;
        private const uint PP_USER_CERTSTORE = 42;
        private const uint CRYPT_FIRST = 1;
        private const uint CRYPT_NEXT = 2;
        private const uint CRYPT_FQCN = 0x10;
        private const uint AT_KEYEXCHANGE = 1;
        private const uint AT_SIGNATURE = 2;
        private const uint KP_CERTIFICATE = 26;
        private const uint CERT_KEY_PROV_INFO_PROP_ID = 2;
        private const int ERROR_NO_MORE_ITEMS = 259;
        private const int NTE_BAD_FLAGS = unchecked((int)0x80090009);
 
        private const uint SCARD_SCOPE_USER = 0;
        private const int SCARD_S_SUCCESS = 0;
        private const int SCARD_E_NO_READERS_AVAILABLE = unchecked((int)0x8010002E);
 
        [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
        private struct CRYPT_KEY_PROV_INFO
        {
            public string pwszContainerName;
            public string pwszProvName;
            public uint dwProvType;
            public uint dwFlags;
            public uint cProvParam;
            public IntPtr rgProvParam;
            public uint dwKeySpec;
        }
 
        [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, EntryPoint = "CryptAcquireContextW")]
        private static extern bool CryptAcquireContext(out IntPtr phProv, string pszContainer, string pszProvider, uint dwProvType, uint dwFlags);
 
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CryptReleaseContext(IntPtr hProv, uint dwFlags);
 
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CryptGetProvParam(IntPtr hProv, uint dwParam, ref IntPtr pbData, ref int pdwDataLen, uint dwFlags);
 
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CryptGetProvParam(IntPtr hProv, uint dwParam, [Out] byte[] pbData, ref int pdwDataLen, uint dwFlags);
 
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CryptGetUserKey(IntPtr hProv, uint dwKeySpec, out IntPtr phUserKey);
 
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CryptGetKeyParam(IntPtr hKey, uint dwParam, [Out] byte[] pbData, ref int pdwDataLen, uint dwFlags);
 
        [DllImport("advapi32.dll", SetLastError = true)]
        private static extern bool CryptDestroyKey(IntPtr hKey);
 
        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern bool CertCloseStore(IntPtr hCertStore, uint dwFlags);
 
        [DllImport("crypt32.dll", SetLastError = true)]
        private static extern bool CertSetCertificateContextProperty(IntPtr pCertContext, uint dwPropId, uint dwFlags, ref CRYPT_KEY_PROV_INFO pvData);
 
        [DllImport("winscard.dll")]
        private static extern int SCardEstablishContext(uint dwScope, IntPtr pvReserved1, IntPtr pvReserved2, out IntPtr phContext);
 
        [DllImport("winscard.dll")]
        private static extern int SCardReleaseContext(IntPtr hContext);
 
        [DllImport("winscard.dll", CharSet = CharSet.Unicode, EntryPoint = "SCardListReadersW")]
        private static extern int SCardListReaders(IntPtr hContext, string mszGroups, [Out] char[] mszReaders, ref int pcchReaders);
    }
}