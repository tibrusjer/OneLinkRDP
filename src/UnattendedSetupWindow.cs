using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace SecureRdpManager
{
    /// <summary>
    /// "OneLinkRDP.exe --unattended-setup": runs elevated (the UAC prompt is the permission check) and asks for
    /// the unattended password twice. The password is typed here, inside the elevated process, so it never
    /// travels on a command line or through a file.
    /// </summary>
    public sealed class UnattendedSetupWindow : Window
    {
        private readonly PasswordBox _password;
        private readonly PasswordBox _confirm;
        private readonly TextBlock _error;

        /// <summary>The accepted password, or null if the user cancelled.</summary>
        public string Password { get; private set; }

        public UnattendedSetupWindow(string partnerId, bool changing)
        {
            Title = "OneLink unattended access";
            Width = 460;
            SizeToContent = SizeToContent.Height;
            ResizeMode = ResizeMode.NoResize;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            Background = UiTheme.BgCanvas;
            Topmost = true;

            var stack = new StackPanel { Margin = new Thickness(24) };

            stack.Children.Add(new TextBlock
            {
                Text = changing ? "Change the unattended password" : "Turn on unattended access",
                FontSize = 18,
                FontWeight = FontWeights.SemiBold,
                Foreground = UiTheme.TextPrimary,
                Margin = new Thickness(0, 0, 0, 10)
            });
            stack.Children.Add(new TextBlock
            {
                Text = "Anyone with this PC's ID (" + RemoteProtocol.FormatPartnerId(partnerId) + ") and this password can see and " +
                       "control it at any time, without anyone here clicking Allow. It also works at the sign-in screen and " +
                       "after a restart, even when OneLink is closed.\n\nUse a password you don't use anywhere else.",
                TextWrapping = TextWrapping.Wrap,
                Foreground = UiTheme.TextSecondary,
                FontSize = 13,
                Margin = new Thickness(0, 0, 0, 16)
            });

            _password = UiTheme.CreatePasswordBox();
            stack.Children.Add(UiTheme.WrapField("Password (at least " + RemoteProtocol.MinUnattendedPasswordLength +
                " characters, with a letter or symbol)", _password));

            _confirm = UiTheme.CreatePasswordBox();
            var confirmWrap = UiTheme.WrapField("Type it again", _confirm);
            confirmWrap.Margin = new Thickness(0, 12, 0, 0);
            stack.Children.Add(confirmWrap);

            _error = new TextBlock
            {
                Foreground = UiTheme.AccentRedText,
                TextWrapping = TextWrapping.Wrap,
                FontSize = 12.5,
                Margin = new Thickness(0, 10, 0, 0),
                Visibility = Visibility.Collapsed
            };
            stack.Children.Add(_error);

            var buttons = new StackPanel
            {
                Orientation = Orientation.Horizontal,
                HorizontalAlignment = HorizontalAlignment.Right,
                Margin = new Thickness(0, 20, 0, 0)
            };
            var cancel = UiTheme.CreateSecondaryButton("Cancel");
            cancel.Padding = new Thickness(14, 8, 14, 8);
            cancel.Margin = new Thickness(0, 0, 8, 0);
            cancel.IsCancel = true;
            cancel.Click += (s, e) => { Password = null; Close(); };
            var ok = UiTheme.CreatePrimaryButton(changing ? "Change password" : "Turn on");
            ok.Padding = new Thickness(14, 8, 14, 8);
            ok.IsDefault = true;
            ok.Click += (s, e) => Accept();
            buttons.Children.Add(cancel);
            buttons.Children.Add(ok);
            stack.Children.Add(buttons);

            Content = stack;
            Loaded += (s, e) => { Activate(); _password.Focus(); Keyboard.Focus(_password); };
        }

        private void Accept()
        {
            string pw = _password.Password;
            string err = RemoteProtocol.ValidateUnattendedPassword(pw);
            if (err == null && pw != _confirm.Password) err = "The two passwords don't match.";
            if (err != null)
            {
                _error.Text = err;
                _error.Visibility = Visibility.Visible;
                return;
            }
            Password = pw;
            Close();
        }

        /// <summary>Shows the dialog on its own WPF Application (we're in a bare elevated process).</summary>
        public static string Ask(string partnerId, bool changing)
        {
            var app = Application.Current ?? new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            var w = new UnattendedSetupWindow(partnerId, changing);
            w.ShowDialog();
            return w.Password;
        }
    }
}
