using System;
using System.Windows;

namespace SecureRdpManager
{
    public static class Program
    {
        [STAThread]
        public static int Main(string[] args)
        {
            // Opt-in admin prompt & lock screen helper (HostService.cs / HostAgent.cs). These modes never show WPF UI.
            if (args != null && args.Length > 0)
            {
                string mode = args[0].ToLowerInvariant();
                if (mode == "--service") return OneLinkHostService.RunService();
                if (mode == "--desktop-agent") return DesktopAgent.Run(args);
                if (mode == "--install-service") return HostServiceManager.InstallElevated();
                if (mode == "--uninstall-service") return HostServiceManager.UninstallElevated();
                if (mode == "--unattended-setup") return HostServiceManager.UnattendedSetupElevated(args);
                if (mode == "--unattended-off") return HostServiceManager.UnattendedOffElevated();
            }

            bool smokeTest = false;
            if (args != null)
            {
                foreach (string arg in args)
                {
                    if (string.Equals(arg, "--smoke-test", StringComparison.OrdinalIgnoreCase))
                        smokeTest = true;
                }
            }

            try
            {
                var app = new Application();
                app.ShutdownMode = ShutdownMode.OnMainWindowClose;
                if (!smokeTest)
                {
                    app.DispatcherUnhandledException += (s, e) =>
                    {
                        MessageBox.Show(
                            "An unexpected error occurred:\n\n" + e.Exception.Message,
                            "OneLink RDP",
                            MessageBoxButton.OK,
                            MessageBoxImage.Warning);
                        e.Handled = true;
                    };
                }

                var window = new MainWindow(smokeTest);
                if (smokeTest)
                {
                    // Verify layout construction cleanly without blocking UI loop
                    window.Measure(new Size(1040, 760));
                    window.Arrange(new Rect(0, 0, 1040, 760));
                    window.Close();
                    return 0;
                }

                app.Run(window);
                return 0;
            }
            catch (Exception ex)
            {
                if (smokeTest)
                {
                    Console.Error.WriteLine(ex.ToString());
                    return 1;
                }

                MessageBox.Show(
                    "OneLink RDP encountered an unexpected error:\n\n" + ex.Message,
                    "Application Error",
                    MessageBoxButton.OK,
                    MessageBoxImage.Error);
                return 1;
            }
        }
    }
}
