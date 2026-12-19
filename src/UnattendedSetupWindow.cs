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
        private readonly CheckBox _totpCheck;
        private readonly StackPanel _passwordPage;
        private readonly StackPanel _totpPage;
        private readonly TextBox _totpCode;
        private readonly TextBlock _totpError;
        private readonly byte[] _existingTotp;
        private readonly string _partnerId;
        private byte[] _newTotp;
        private string _acceptedPassword;

        /// <summary>The accepted password, or null if the user cancelled.</summary>
        public string Password { get; private set; }

        /// <summary>Authenticator secret to use (kept, new, or null for password only).</summary>
        public byte[] TotpSecret { get; private set; }

        public UnattendedSetupWindow(string partnerId, bool changing, byte[] existingTotp)
        {
            _partnerId = partnerId;
            _existingTotp = existingTotp;
            Title = "OneLink unattended access";
            Width = 460;
            SizeToContent = SizeToContent.Height;
            ResizeMode = ResizeMode.NoResize;
            WindowStartupLocation = WindowStartupLocation.CenterScreen;
            Background = UiTheme.BgCanvas;
            Topmost = true;

            var outer = new StackPanel { Margin = new Thickness(24) };
            var stack = new StackPanel();
            _passwordPage = stack;
            outer.Children.Add(stack);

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

            _totpCheck = UiTheme.CreateCheckBox("Also ask for a code from an authenticator app (recommended)");
            _totpCheck.Margin = new Thickness(0, 14, 0, 0);
            _totpCheck.IsChecked = existingTotp != null;
            _totpCheck.ToolTip = "Google Authenticator, Microsoft Authenticator, 1Password and similar apps. " +
                                 "Someone who learns the password still can't get in without your phone.";
            stack.Children.Add(_totpCheck);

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

            // Second page: add the authenticator secret to an app and prove it works
            _totpPage = new StackPanel { Visibility = Visibility.Collapsed };
            _totpCode = UiTheme.CreateTextBox(16);
            _totpCode.MaxLength = 7;
            _totpError = new TextBlock
            {
                Foreground = UiTheme.AccentRedText,
                TextWrapping = TextWrapping.Wrap,
                FontSize = 12.5,
                Margin = new Thickness(0, 10, 0, 0),
                Visibility = Visibility.Collapsed
            };
            outer.Children.Add(_totpPage);

            Content = outer;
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
            if (_totpCheck.IsChecked != true)
            {
                Password = pw;
                TotpSecret = null;
                Close();
                return;
            }
            if (_existingTotp != null)
            {
                Password = pw;
                TotpSecret = _existingTotp; // keep the app that's already set up
                Close();
                return;
            }
            _acceptedPassword = pw;
            ShowTotpPage();
        }

        private void ShowTotpPage()
        {
            _newTotp = Totp.NewSecret();
            _passwordPage.Visibility = Visibility.Collapsed;
            _totpPage.Children.Clear();
            _totpPage.Visibility = Visibility.Visible;

            _totpPage.Children.Add(new TextBlock
            {
                Text = "Add OneLink to your authenticator app",
                FontSize = 18,
                FontWeight = FontWeights.SemiBold,
                Foreground = UiTheme.TextPrimary,
                Margin = new Thickness(0, 0, 0, 10)
            });
            _totpPage.Children.Add(new TextBlock
            {
                Text = "In the app, choose to add an account by entering a setup key, and type this key " +
                       "(time-based, 6 digits). Then type the code the app shows.",
                TextWrapping = TextWrapping.Wrap,
                Foreground = UiTheme.TextSecondary,
                FontSize = 13,
                Margin = new Thickness(0, 0, 0, 12)
            });
            var key = UiTheme.CreateTextBox(16);
            key.IsReadOnly = true;
            key.FontFamily = new FontFamily("Consolas");
            key.Text = Totp.Grouped(_newTotp);
            _totpPage.Children.Add(UiTheme.WrapField("Setup key for OneLink " + RemoteProtocol.FormatPartnerId(_partnerId), key));

            var copyLink = UiTheme.CreateGhostButton("Copy as otpauth:// link");
            copyLink.FontSize = 12;
            copyLink.HorizontalAlignment = HorizontalAlignment.Left;
            copyLink.Margin = new Thickness(0, 6, 0, 0);
            copyLink.Click += (s, e) => { try { Clipboard.SetText(Totp.OtpAuthUri(_newTotp, _partnerId)); } catch { } };
            _totpPage.Children.Add(copyLink);

            var codeWrap = UiTheme.WrapField("Code from the app", _totpCode);
            codeWrap.Margin = new Thickness(0, 14, 0, 0);
            _totpPage.Children.Add(codeWrap);
            _totpPage.Children.Add(_totpError);

            var buttons = new StackPanel { Orientation = Orientation.Horizontal, HorizontalAlignment = HorizontalAlignment.Right, Margin = new Thickness(0, 20, 0, 0) };
            var cancel = UiTheme.CreateSecondaryButton("Cancel");
            cancel.Padding = new Thickness(14, 8, 14, 8);
            cancel.Margin = new Thickness(0, 0, 8, 0);
            cancel.IsCancel = true;
            cancel.Click += (s, e) => { Password = null; Close(); };
            var finish = UiTheme.CreatePrimaryButton("Check code and finish");
            finish.Padding = new Thickness(14, 8, 14, 8);
            finish.IsDefault = true;
            finish.Click += (s, e) =>
            {
                if (Totp.Verify(_newTotp, _totpCode.Text, DateTime.UtcNow) < 0)
                {
                    _totpError.Text = "That code doesn't match. Check the key, and that the time on your phone and this PC is right.";
                    _totpError.Visibility = Visibility.Visible;
                    return;
                }
                Password = _acceptedPassword;
                TotpSecret = _newTotp;
                Close();
            };
            buttons.Children.Add(cancel);
            buttons.Children.Add(finish);
            _totpPage.Children.Add(buttons);
            _totpCode.Focus();
        }

        /// <summary>Shows the dialog on its own WPF Application (we're in a bare elevated process).</summary>
        public static string Ask(string partnerId, bool changing, byte[] existingTotp, out byte[] totpSecret)
        {
            var app = Application.Current ?? new Application { ShutdownMode = ShutdownMode.OnExplicitShutdown };
            var w = new UnattendedSetupWindow(partnerId, changing, existingTotp);
            w.ShowDialog();
            totpSecret = w.TotpSecret;
            return w.Password;
        }
    }
}
