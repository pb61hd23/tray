using System;
using System.Threading.Tasks;

namespace POSPrint
{
    class Program
    {
        static async Task Main(string[] args)
        {
            var certificateUrl = GetCertificateUrl(args);
            var certManager = new CertificateManager(certificateUrl);
            var certificate = await certManager.GetCertificateAsync();

            // ...existing code...
        }

        private static string GetCertificateUrl(string[] args)
        {
            var defaultUrl = "https://f90785ff-98e1-4074-a187-db09bf340061-00-2og8nfv30em1t.picard.replit.dev/api/certificates/root.pem";
            
            if (args.Length > 0)
            {
                foreach (var arg in args)
                {
                    if (arg.StartsWith("--cert-url="))
                    {
                        return arg.Substring("--cert-url=".Length);
                    }
                }
            }

            return defaultUrl;
        }
    }
}