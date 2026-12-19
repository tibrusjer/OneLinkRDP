using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;

namespace SecureRdpManager
{
    /// <summary>
    /// Persistent, always-on-top mini bar shown at the top of the Host PC screen whenever
    /// remote control is active so the local user always sees who is connected and can stop
    /// remote control in 1 click.
    /// </summary>
    public sealed class HostSessionBar : Window
    {
        public event Action StopRequested;
        public event Action SendFileRequested;
        public event Action OpenReceivedFolderRequested;
        public event Action ChatRequested;
        /// <summary>Argument: true = pause the viewer's mouse and keyboard, false = give control back.</summary>
        public event Action<bool> PauseInputRequested;
        /// <summary>(clipboard allowed, files allowed)</summary>
        public event Action<bool, bool> PermissionsChanged;

        private readonly TextBlock _transferText;

        public HostSessionBar(string viewerName)
        {
            WindowStyle = WindowStyle.None;
            AllowsTransparency = true;
            Background = Brushes.Transparent;
            Topmost = true;
            ShowInTaskbar = false;
            ResizeMode = ResizeMode.NoResize;
            SizeToContent = SizeToContent.WidthAndHeight;

            var card = new Border
            {
                Background = UiTheme.Brush("#065F46"),
                BorderBrush = UiTheme.AccentGreen,
                BorderThickness = new Thickness(1.5),
                CornerRadius = new CornerRadius(0, 0, 10, 10),
                Padding = new Thickness(16, 7, 12, 7)
            };

            var stack = new StackPanel();
            var row = new StackPanel { Orientation = Orientation.Horizontal, VerticalAlignment = VerticalAlignment.Center };
            row.Children.Add(new TextBlock
            {
                Text = "●  Remote Control Active (" + (string.IsNullOrWhiteSpace(viewerName) ? "Viewer" : viewerName) + ")",
                Foreground = Brushes.White,
                FontFamily = new FontFamily("Segoe UI"),
                FontSize = 12.5,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center,
                Margin = new Thickness(0, 0, 14, 0)
            });

            var sendBtn = UiTheme.CreateSecondaryButton("Send File");
            sendBtn.Padding = new Thickness(10, 4, 10, 4);
            sendBtn.FontSize = 11.5;
            sendBtn.Margin = new Thickness(0, 0, 6, 0);
            sendBtn.ToolTip = "Send a file from this PC to the person controlling it";
            sendBtn.Click += (s, e) =>
            {
                var h = SendFileRequested;
                if (h != null) h();
            };
            row.Children.Add(sendBtn);

            var chatBtn = UiTheme.CreateSecondaryButton("Chat");
            chatBtn.Padding = new Thickness(10, 4, 10, 4);
            chatBtn.FontSize = 11.5;
            chatBtn.Margin = new Thickness(0, 0, 6, 0);
            chatBtn.ToolTip = "Chat with the person controlling this PC";
            chatBtn.Click += (s, e) =>
            {
                var h = ChatRequested;
                if (h != null) h();
            };
            row.Children.Add(chatBtn);

            var pauseBtn = UiTheme.CreateSecondaryButton("Pause control");
            pauseBtn.Padding = new Thickness(10, 4, 10, 4);
            pauseBtn.FontSize = 11.5;
            pauseBtn.Margin = new Thickness(0, 0, 6, 0);
            pauseBtn.ToolTip = "Stop the partner's mouse and keyboard for now. They can still see the screen.";
            bool paused = false;
            pauseBtn.Click += (s, e) =>
            {
                paused = !paused;
                pauseBtn.Content = paused ? "Resume control" : "Pause control";
                var h = PauseInputRequested;
                if (h != null) h(paused);
            };
            row.Children.Add(pauseBtn);

            var allowMenu = new ContextMenu();
            var clipItem = new MenuItem { Header = "Shared clipboard", IsCheckable = true, IsChecked = true };
            var filesItem = new MenuItem { Header = "File transfer", IsCheckable = true, IsChecked = true };
            RoutedEventHandler permChanged = (s, e) =>
            {
                var h = PermissionsChanged;
                if (h != null) h(clipItem.IsChecked, filesItem.IsChecked);
            };
            clipItem.Click += permChanged;
            filesItem.Click += permChanged;
            allowMenu.Items.Add(clipItem);
            allowMenu.Items.Add(filesItem);
            var allowBtn = UiTheme.CreateSecondaryButton("Allow \u25BE");
            allowBtn.Padding = new Thickness(10, 4, 10, 4);
            allowBtn.FontSize = 11.5;
            allowBtn.Margin = new Thickness(0, 0, 6, 0);
            allowBtn.ToolTip = "Choose what the partner may use in this session";
            allowBtn.ContextMenu = allowMenu;
            allowBtn.Click += (s, e) => { allowMenu.PlacementTarget = allowBtn; allowMenu.Placement = System.Windows.Controls.Primitives.PlacementMode.Bottom; allowMenu.IsOpen = true; };
            row.Children.Add(allowBtn);

            var stopBtn = UiTheme.CreateDangerButton("Stop Session");
            stopBtn.Padding = new Thickness(10, 4, 10, 4);
            stopBtn.FontSize = 11.5;
            stopBtn.Click += (s, e) =>
            {
                var h = StopRequested;
                if (h != null) h();
            };
            row.Children.Add(stopBtn);
            stack.Children.Add(row);

            _transferText = new TextBlock
            {
                Foreground = Brushes.White,
                FontFamily = new FontFamily("Segoe UI"),
                FontSize = 11.5,
                Margin = new Thickness(0, 4, 0, 0),
                Visibility = Visibility.Collapsed,
                Cursor = System.Windows.Input.Cursors.Hand,
                ToolTip = "Open the folder with received files"
            };
            _transferText.MouseLeftButtonUp += (s, e) =>
            {
                var h = OpenReceivedFolderRequested;
                if (h != null) h();
            };
            stack.Children.Add(_transferText);
            card.Child = stack;
            Content = card;

            Loaded += (s, e) => Recenter();
            SizeChanged += (s, e) => Recenter();
        }

        private void Recenter()
        {
            Left = Math.Max(0, (SystemParameters.PrimaryScreenWidth - ActualWidth) / 2.0);
            Top = 0;
        }

        /// <summary>Shows a one-line file transfer status under the buttons (null hides it).</summary>
        /// <summary>Shows or hides "Being recorded by the partner" under the buttons.</summary>
        public void SetRecording(bool on)
        {
            if (_recordingText == null)
            {
                _recordingText = new TextBlock
                {
                    Text = "\u25CF  The partner is recording this session",
                    Foreground = UiTheme.AccentRedText,
                    FontFamily = new FontFamily("Segoe UI"),
                    FontSize = 11.5,
                    FontWeight = FontWeights.SemiBold,
                    Margin = new Thickness(0, 4, 0, 0)
                };
                var stack = _transferText.Parent as Panel;
                if (stack != null) stack.Children.Add(_recordingText);
            }
            _recordingText.Visibility = on ? Visibility.Visible : Visibility.Collapsed;
        }

        private TextBlock _recordingText;

        public void SetTransferStatus(string text)
        {
            _transferText.Text = text ?? "";
            _transferText.Visibility = string.IsNullOrEmpty(text) ? Visibility.Collapsed : Visibility.Visible;
        }
    }
}
