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
                Trace.TraceWarning("SmartCard: aucun certificat utilisable ({0} certificat(s) lus).", all.Count);
                return null;
            }

            Trace.TraceInformation("SmartCard: certificat retenu '{0}' (émetteur '{1}', lecteur '{2}').",
                match.Certificate.Subject, match.Certificate.Issuer, match.Reader);
            return match.Certificate;
        }

        /// <summary>
        /// Lit tous les certificats de toutes les cartes présentes dans la session (WHfB compris).
        /// </summary>
        public static List<CardCertificate> ReadCertificates(int providerType, string providerName)
        {
            // Le CSP configuré peut être celui des cartes physiques (CSP éditeur) : la carte virtuelle
            // WHfB, elle, répond au Base Smart Card CSP. On essaie donc les deux.
            var providers = new List<CspInfo> { new CspInfo { Type = providerType, Name = providerName } };
            if (!string.Equals(providerName, BaseSmartCardCsp, StringComparison.OrdinalIgnoreCase))
                providers.Add(new CspInfo { Type = PROV_RSA_FULL, Name = BaseSmartCardCsp });

            var result = new List<CardCertificate>();

            foreach (string reader in ListReaders())
            {
                bool isWindowsHello = reader.StartsWith(WindowsHelloReaderPrefix, StringComparison.OrdinalIgnoreCase);

                try
                {
                    List<X509Certificate2> certs = ReadCertificatesFromReader(reader, providers);
                    Trace.TraceInformation("SmartCard: {0} certificat(s) lu(s) sur '{1}'.", certs.Count, reader);

                    result.AddRange(certs.Select(c => new CardCertificate
                    {
                        Reader = reader,
                        IsWindowsHello = isWindowsHello,
                        Certificate = c
                    }));
                }
                catch (Win32Exception ex)
                {
                    // Ex. 0x8010000C SCARD_E_NO_SMARTCARD (lecteur vide), 0x80100069 carte retirée...
                    Trace.TraceWarning("SmartCard: lecture impossible sur '{0}' : 0x{1:X8} {2}",
                        reader, ex.NativeErrorCode, ex.Message);
                }
            }

            return result;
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
                Trace.TraceWarning("SmartCard: SCardEstablishContext a échoué : 0x{0:X8}", rc);
                return readers;
            }

            try
            {
                int length = 0;
                rc = SCardListReaders(hContext, null, null, ref length);
                if (rc == SCARD_E_NO_READERS_AVAILABLE)
                {
                    Trace.TraceWarning("SmartCard: aucun lecteur visible dans cette session (redirection carte à puce désactivée ?).");
                    return readers;
                }
                if (rc != SCARD_S_SUCCESS)
                {
                    Trace.TraceWarning("SmartCard: SCardListReaders a échoué : 0x{0:X8}", rc);
                    return readers;
                }

                var buffer = new char[length];
                rc = SCardListReaders(hContext, null, buffer, ref length);
                if (rc != SCARD_S_SUCCESS)
                {
                    Trace.TraceWarning("SmartCard: SCardListReaders a échoué : 0x{0:X8}", rc);
                    return readers;
                }

                // Multi-chaîne : "lecteur1\0lecteur2\0\0"
                readers.AddRange(new string(buffer, 0, length)
                    .Split(new[] { '\0' }, StringSplitOptions.RemoveEmptyEntries));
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
            Win32Exception lastError = null;

            foreach (CspInfo csp in providers)
            {
                try
                {
                    List<X509Certificate2> certs = ReadCertificatesFromReader(reader, csp.Type, csp.Name);
                    if (certs.Count > 0)
                        return certs;
                }
                catch (Win32Exception ex)
                {
                    lastError = ex;
                }
            }

            if (lastError != null)
                throw lastError;

            return new List<X509Certificate2>();
        }

        private static List<X509Certificate2> ReadCertificatesFromReader(string reader, int providerType, string providerName)
        {
            // "\\.\<lecteur>\" : on cible explicitement la carte de CE lecteur,
            // au lieu de laisser le CSP choisir "la" carte par défaut.
            string readerScope = @"\\.\" + reader + @"\";

            IntPtr hProv;
            if (!CryptAcquireContext(out hProv, readerScope, providerName, (uint)providerType,
                    CRYPT_VERIFYCONTEXT | CRYPT_SILENT))
            {
                throw new Win32Exception(Marshal.GetLastWin32Error());
            }

            try
            {
                // 1) Base Smart Card CSP / minidriver (dont WHfB) : magasin des certificats de la carte,
                //    avec CRYPT_KEY_PROV_INFO déjà renseigné.
                List<X509Certificate2> certs = TryReadUserCertStore(hProv);
                if (certs != null && certs.Count > 0)
                    return certs;

                // 2) Sinon : énumération des conteneurs + KP_CERTIFICATE (comme certutil -scinfo).
                return ReadByContainerEnumeration(hProv, readerScope, providerType, providerName);
            }
            finally
            {
                CryptReleaseContext(hProv, 0);
            }
        }

        private static List<X509Certificate2> TryReadUserCertStore(IntPtr hProv)
        {
            IntPtr hStore = IntPtr.Zero;
            int size = IntPtr.Size;
            if (!CryptGetProvParam(hProv, PP_USER_CERTSTORE, ref hStore, ref size, 0) || hStore == IntPtr.Zero)
                return null;

            try
            {
                // X509Store(IntPtr) duplique le handle : on peut fermer le nôtre ensuite.
                using (var store = new X509Store(hStore))
                {
                    return store.Certificates.Cast<X509Certificate2>().ToList();
                }
            }
            finally
            {
                CertCloseStore(hStore, 0);
            }
        }

        private static List<X509Certificate2> ReadByContainerEnumeration(
            IntPtr hReaderProv, string readerScope, int providerType, string providerName)
        {
            var result = new List<X509Certificate2>();

            foreach (string container in EnumerateContainers(hReaderProv, readerScope))
            {
                IntPtr hProv;
                if (!CryptAcquireContext(out hProv, container, providerName, (uint)providerType,
                        CRYPT_VERIFYCONTEXT | CRYPT_SILENT))
                {
                    Trace.TraceWarning("SmartCard: ouverture de '{0}' impossible : 0x{1:X8}",
                        container, Marshal.GetLastWin32Error());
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

        private static List<string> EnumerateContainers(IntPtr hProv, string readerScope)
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
                    throw new Win32Exception(error);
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
        /// propagation quand il copie le certificat dans My). Ensuite HasPrivateKey == true et
        /// GetRSAPrivateKey() ouvre la clé sur la carte.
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
