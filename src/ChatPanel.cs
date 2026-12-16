using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace SecureRdpManager
{
    /// <summary>Chat during a session: message list, text box and Send. Used by the viewer and the host.</summary>
    public sealed class ChatPanel : Border
    {
        private readonly StackPanel _messages;
        private readonly ScrollViewer _scroll;
        private readonly TextBox _input;

        /// <summary>The user wants to send this text. The owner sends it and calls <see cref="AddMessage"/>.</summary>
        public event Action<string> SendRequested;

        public ChatPanel(string title)
        {
            Background = UiTheme.BgHeader;
            BorderBrush = UiTheme.BorderSubtle;
            BorderThickness = new Thickness(1, 0, 0, 0);

            var grid = new Grid();
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });
            grid.RowDefinitions.Add(new RowDefinition { Height = new GridLength(1, GridUnitType.Star) });
            grid.RowDefinitions.Add(new RowDefinition { Height = GridLength.Auto });

            var header = new TextBlock
            {
                Text = title,
                FontSize = 13,
                FontWeight = FontWeights.SemiBold,
                Foreground = UiTheme.TextPrimary,
                Margin = new Thickness(12, 10, 12, 6)
            };
            Grid.SetRow(header, 0);
            grid.Children.Add(header);

            _messages = new StackPanel { Margin = new Thickness(10, 0, 10, 0) };
            _scroll = new ScrollViewer { Content = _messages, VerticalScrollBarVisibility = ScrollBarVisibility.Auto };
            Grid.SetRow(_scroll, 1);
            grid.Children.Add(_scroll);

            var inputRow = new DockPanel { Margin = new Thickness(10) };
            var send = UiTheme.CreatePrimaryButton("Send");
            send.Padding = new Thickness(12, 6, 12, 6);
            send.Margin = new Thickness(6, 0, 0, 0);
            send.Click += (s, e) => Submit();
            DockPanel.SetDock(send, Dock.Right);
            inputRow.Children.Add(send);
            _input = UiTheme.CreateTextBox(13);
            _input.MaxLength = ChatCodec.MaxChars;
            _input.AcceptsReturn = false;
            _input.KeyDown += (s, e) => { if (e.Key == Key.Enter) { Submit(); e.Handled = true; } };
            inputRow.Children.Add(_input);
            Grid.SetRow(inputRow, 2);
            grid.Children.Add(inputRow);

            Child = grid;
        }

        public void FocusInput()
        {
            _input.Focus();
            Keyboard.Focus(_input);
        }

        private void Submit()
        {
            string text = (_input.Text ?? "").Trim();
            if (text.Length == 0) return;
            _input.Clear();
            var h = SendRequested;
            if (h != null) h(text);
        }

        public void AddMessage(bool fromMe, string sender, string text)
        {
            var bubble = new Border
            {
                Background = fromMe ? UiTheme.Brush("#1E3A8A") : UiTheme.BgCard,
                BorderBrush = UiTheme.BorderSubtle,
                BorderThickness = new Thickness(1),
                CornerRadius = new CornerRadius(8),
                Padding = new Thickness(9, 6, 9, 6),
                Margin = new Thickness(fromMe ? 30 : 0, 0, fromMe ? 0 : 30, 6),
                HorizontalAlignment = fromMe ? HorizontalAlignment.Right : HorizontalAlignment.Left
            };
            var stack = new StackPanel();
            stack.Children.Add(new TextBlock
            {
                Text = (fromMe ? "You" : sender) + "  ·  " + DateTime.Now.ToString("HH:mm"),
                FontSize = 10.5,
                Foreground = UiTheme.TextMuted
            });
            stack.Children.Add(new TextBox
            {
                Text = text,
                IsReadOnly = true,
                BorderThickness = new Thickness(0),
                Background = Brushes.Transparent,
                Foreground = UiTheme.TextPrimary,
                FontSize = 13,
                TextWrapping = TextWrapping.Wrap
            });
            bubble.Child = stack;
            _messages.Children.Add(bubble);
            if (_messages.Children.Count > 500) _messages.Children.RemoveAt(0);
            _scroll.ScrollToEnd();
        }

        public void AddNotice(string text)
        {
            _messages.Children.Add(new TextBlock
            {
                Text = text,
                FontSize = 11.5,
                Foreground = UiTheme.TextMuted,
                TextWrapping = TextWrapping.Wrap,
                HorizontalAlignment = HorizontalAlignment.Center,
                Margin = new Thickness(0, 2, 0, 8)
            });
            _scroll.ScrollToEnd();
        }
    }

    /// <summary>Host-side chat window, opened from the session bar or when the viewer writes.</summary>
    public sealed class HostChatWindow : Window
    {
        public ChatPanel Panel { get; private set; }

        public HostChatWindow(string viewerName)
        {
            Title = "OneLink chat with " + viewerName;
            Width = 340;
            Height = 440;
            Topmost = true;
            ShowInTaskbar = true;
            WindowStartupLocation = WindowStartupLocation.Manual;
            Left = SystemParameters.WorkArea.Right - Width - 16;
            Top = SystemParameters.WorkArea.Bottom - Height - 16;
            Background = UiTheme.BgHeader;
            Panel = new ChatPanel("Chat with " + viewerName);
            Panel.BorderThickness = new Thickness(0);
            Content = Panel;
            Activated += (s, e) => Panel.FocusInput();
        }
    }
}
