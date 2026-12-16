using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace SecureRdpManager
{
    /// <summary>
    /// First-run welcome: asks "Get help" or "Help someone" in plain words, then points at
    /// the exact buttons to use on the main screen. Reopened with the Help button.
    /// </summary>
    public partial class MainWindow
    {
        private Border _welcomeOverlay;
        private Border _hostGuide;
        private Border _viewerGuide;

        private Border BuildWelcomeOverlay()
        {
            var card = new Border
            {
                Background = UiTheme.BgCard,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(14),
                Padding = new Thickness(32, 28, 32, 22),
                MaxWidth = 760,
                HorizontalAlignment = HorizontalAlignment.Center,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(24)
            };
            var stack = new StackPanel();

            stack.Children.Add(new TextBlock
            {
                Text = "Welcome to OneLink",
                FontSize = 26,
                FontWeight = FontWeights.Bold,
                Foreground = UiTheme.TextPrimary,
                HorizontalAlignment = HorizontalAlignment.Center
            });
            stack.Children.Add(new TextBlock
            {
                Text = "What would you like to do?",
                FontSize = 15,
                Foreground = UiTheme.TextSecondary,
                HorizontalAlignment = HorizontalAlignment.Center,
                Margin = new Thickness(0, 6, 0, 22)
            });

            var tiles = new Grid();
            tiles.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });
            tiles.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(16) });
            tiles.ColumnDefinitions.Add(new ColumnDefinition { Width = new GridLength(1, GridUnitType.Star) });

            var getHelp = CreateWelcomeTile(
                "Get help on this PC",
                "Someone you trust sees your screen and fixes things for you. You give them two numbers that OneLink shows you.",
                UiTheme.AccentBlue, UiTheme.AccentBlueHover);
            getHelp.Click += (s, e) => FinishWelcome(true);
            Grid.SetColumn(getHelp, 0);
            tiles.Children.Add(getHelp);

            var giveHelp = CreateWelcomeTile(
                "Help someone else",
                "See and control a friend's or relative's PC. Ask them to open OneLink and send you the two numbers it shows.",
                UiTheme.AccentGreenDark, UiTheme.AccentGreen);
            giveHelp.Click += (s, e) => FinishWelcome(false);
            Grid.SetColumn(giveHelp, 2);
            tiles.Children.Add(giveHelp);
            stack.Children.Add(tiles);

            var foot = new DockPanel { Margin = new Thickness(0, 20, 0, 0) };
            var skip = UiTheme.CreateGhostButton("Skip");
            skip.Click += (s, e) => FinishWelcome(null);
            DockPanel.SetDock(skip, Dock.Right);
            foot.Children.Add(skip);
            foot.Children.Add(new TextBlock
            {
                Text = "Nobody can see or control your PC unless you give them your ID and PIN, and OneLink asks you first. You can come back here with the Help button at the top.",
                FontSize = 12,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 12, 0)
            });
            stack.Children.Add(foot);

            card.Child = stack;

            return new Border
            {
                Background = new SolidColorBrush(Color.FromArgb(0xF2, 0x0B, 0x11, 0x20)),
                Child = new ScrollViewer
                {
                    VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                    HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled,
                    Content = card
                },
                Visibility = Visibility.Collapsed
            };
        }

        private static Button CreateWelcomeTile(string title, string body, Brush bg, Brush hover)
        {
            var content = new StackPanel();
            content.Children.Add(new TextBlock
            {
                Text = title,
                FontSize = 19,
                FontWeight = FontWeights.Bold,
                Foreground = Brushes.White,
                TextWrapping = TextWrapping.Wrap,
                Margin = new Thickness(0, 0, 0, 8)
            });
            content.Children.Add(new TextBlock
            {
                Text = body,
                FontSize = 13,
                FontWeight = FontWeights.Normal,
                Foreground = Brushes.White,
                Opacity = 0.9,
                TextWrapping = TextWrapping.Wrap
            });

            return new Button
            {
                Content = content,
                Style = UiTheme.CreateRoundedButtonStyle(bg, hover, hover, Brushes.White, 12),
                Padding = new Thickness(22, 20, 22, 22),
                HorizontalContentAlignment = HorizontalAlignment.Left,
                VerticalAlignment = VerticalAlignment.Stretch
            };
        }

        /// <summary>A short numbered how-to shown inside a home card after the welcome choice.</summary>
        private static Border CreateGuide(string heading, string[] steps)
        {
            var sp = new StackPanel();
            sp.Children.Add(new TextBlock
            {
                Text = heading,
                FontSize = 13,
                FontWeight = FontWeights.SemiBold,
                Foreground = UiTheme.AccentAmberText,
                Margin = new Thickness(0, 0, 0, 4)
            });
            for (int i = 0; i < steps.Length; i++)
            {
                sp.Children.Add(new TextBlock
                {
                    Text = (i + 1) + ".  " + steps[i],
                    FontSize = 12.5,
                    Foreground = UiTheme.TextSecondary,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 2, 0, 0)
                });
            }
            return new Border
            {
                Background = UiTheme.BgAmberTint,
                BorderBrush = UiTheme.AccentAmber,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(12, 10, 12, 10),
                Margin = new Thickness(0, 0, 0, 14),
                Visibility = Visibility.Collapsed,
                Child = sp
            };
        }

        private Border BuildHostGuide()
        {
            return CreateGuide("How to get help", new[]
            {
                "Click Copy ID & Password below.",
                "Paste it into an email, text or chat to your helper, or read the numbers out over the phone.",
                "When OneLink asks if your helper may control your screen, click Yes.",
                "To end the session, click Stop in the bar at the top of your screen."
            });
        }

        private Border BuildViewerGuide()
        {
            return CreateGuide("How to help someone", new[]
            {
                "Ask them to open OneLink on their PC and send you their ID and PIN.",
                "Type both numbers here, or copy their whole message and click Paste & Go.",
                "Their screen opens in a new window once they click Yes."
            });
        }

        private void ShowWelcome()
        {
            if (_welcomeOverlay == null) return;
            _welcomeOverlay.Visibility = Visibility.Visible;
        }

        /// <param name="getHelp">true = get help, false = help someone, null = skipped.</param>
        private void FinishWelcome(bool? getHelp)
        {
            _welcomeOverlay.Visibility = Visibility.Collapsed;
            if (_settings.WelcomeCompleted != true)
            {
                _settings.WelcomeCompleted = true;
                _settingsStore.Save(_settings);
            }
            SwitchView(0);

            if (_hostGuide != null) _hostGuide.Visibility = getHelp == true ? Visibility.Visible : Visibility.Collapsed;
            if (_viewerGuide != null) _viewerGuide.Visibility = getHelp == false ? Visibility.Visible : Visibility.Collapsed;

            if (getHelp == true)
            {
                SetStatus("Click Copy ID & Password, then send it to the person helping you.");
                Dispatcher.BeginInvoke(new Action(() => _copyIdPinBtn.Focus()));
            }
            else if (getHelp == false)
            {
                SetStatus("Type the ID and PIN your partner sent you, then click Connect.");
                Dispatcher.BeginInvoke(new Action(() => _partnerIdInput.Focus()));
            }
        }
    }
}
