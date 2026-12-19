using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace SecureRdpManager
{
    /// <summary>Viewer side of the remote command prompt: output pane, command line with history.</summary>
    public sealed class ShellWindow : Window
    {
        private const int MaxOutputChars = 200000;
        private readonly TextBox _output;
        private readonly TextBox _input;
        private readonly List<string> _history = new List<string>();
        private int _historyPos;

        public event Action<string> CommandEntered;
        public bool IsEnded { get; private set; }

        public ShellWindow(Window owner, string title)
        {
            Title = title;
            Width = 820;
            Height = 520;
            Owner = owner;
            WindowStartupLocation = WindowStartupLocation.CenterOwner;
            Background = UiTheme.Brush("#0C0C0C");

            var mono = new FontFamily("Cascadia Mono, Consolas, Courier New");
            _output = new TextBox
            {
                IsReadOnly = true,
                FontFamily = mono,
                FontSize = 13,
                Background = UiTheme.Brush("#0C0C0C"),
                Foreground = UiTheme.Brush("#CCCCCC"),
                BorderThickness = new Thickness(0),
                TextWrapping = TextWrapping.Wrap,
                VerticalScrollBarVisibility = ScrollBarVisibility.Auto,
                Padding = new Thickness(8)
            };
            _input = new TextBox
            {
                FontFamily = mono,
                FontSize = 13,
                Background = UiTheme.Brush("#1A1A1A"),
                Foreground = Brushes.White,
                CaretBrush = Brushes.White,
                BorderBrush = UiTheme.BorderSubtle,
                Padding = new Thickness(8, 6, 8, 6),
                MaxLength = PipeShell.MaxLineChars
            };
            _input.PreviewKeyDown += OnInputKey;

            var dock = new DockPanel();
            var hint = new TextBlock
            {
                Text = "Runs on the partner PC as the signed-in user. Type a command and press Enter. Close this window to end it.",
                Foreground = UiTheme.TextMuted,
                FontSize = 11.5,
                Margin = new Thickness(8, 4, 8, 4)
            };
            DockPanel.SetDock(hint, Dock.Bottom);
            dock.Children.Add(hint);
            DockPanel.SetDock(_input, Dock.Bottom);
            dock.Children.Add(_input);
            dock.Children.Add(_output);
            Content = dock;
            Loaded += (s, e) => _input.Focus();
        }

        private void OnInputKey(object sender, KeyEventArgs e)
        {
            if (e.Key == Key.Enter)
            {
                e.Handled = true;
                if (IsEnded) return;
                string line = _input.Text;
                _input.Clear();
                if (line.Length > 0 && (_history.Count == 0 || _history[_history.Count - 1] != line)) _history.Add(line);
                _historyPos = _history.Count;
                var h = CommandEntered;
                if (h != null) h(line);
            }
            else if (e.Key == Key.Up && _history.Count > 0)
            {
                e.Handled = true;
                _historyPos = Math.Max(0, _historyPos - 1);
                _input.Text = _history[_historyPos];
                _input.CaretIndex = _input.Text.Length;
            }
            else if (e.Key == Key.Down && _history.Count > 0)
            {
                e.Handled = true;
                _historyPos = Math.Min(_history.Count, _historyPos + 1);
                _input.Text = _historyPos < _history.Count ? _history[_historyPos] : "";
                _input.CaretIndex = _input.Text.Length;
            }
        }

        public void Append(string text)
        {
            if (string.IsNullOrEmpty(text)) return;
            _output.AppendText(text.Replace("\r\n", "\n").Replace("\n", Environment.NewLine));
            if (_output.Text.Length > MaxOutputChars) _output.Text = _output.Text.Substring(_output.Text.Length - MaxOutputChars / 2);
            _output.ScrollToEnd();
        }

        public void MarkEnded(string reason)
        {
            IsEnded = true;
            Append(Environment.NewLine + "[" + reason + "]" + Environment.NewLine);
            _input.IsEnabled = false;
        }
    }
}
