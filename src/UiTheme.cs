using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;

namespace SecureRdpManager
{
    /// <summary>
    /// Modern dark-mode WPF visual system (rounded buttons with hover states,
    /// focus-ring inputs, segmented nav pills, status badges, and cards).
    /// Zero external dependencies — pure .NET Framework 4.x WPF.
    /// </summary>
    public static class UiTheme
    {
        public static readonly Brush BgCanvas = Brush("#0B1120");
        public static readonly Brush BgHeader = Brush("#111827");
        public static readonly Brush BgCard = Brush("#151F32");
        public static readonly Brush BgCardHighlight = Brush("#172540");
        public static readonly Brush BgInput = Brush("#0A101D");
        public static readonly Brush BorderSubtle = Brush("#263449");
        public static readonly Brush BorderFocus = Brush("#3B82F6");

        public static readonly Brush TextPrimary = Brush("#F8FAFC");
        public static readonly Brush TextSecondary = Brush("#CBD5E1");
        public static readonly Brush TextMuted = Brush("#8B9BB4");

        public static readonly Brush AccentBlue = Brush("#2563EB");
        public static readonly Brush AccentBlueHover = Brush("#3B82F6");
        public static readonly Brush AccentGreen = Brush("#10B981");
        public static readonly Brush AccentGreenDark = Brush("#059669");
        public static readonly Brush AccentGreenText = Brush("#6EE7B7");
        public static readonly Brush BgGreenTint = Brush("#064E3B");

        public static readonly Brush AccentAmber = Brush("#F59E0B");
        public static readonly Brush AccentAmberText = Brush("#FCD34D");
        public static readonly Brush BgAmberTint = Brush("#451A03");

        public static readonly Brush AccentRed = Brush("#EF4444");
        public static readonly Brush AccentRedDark = Brush("#B91C1C");
        public static readonly Brush AccentRedText = Brush("#FCA5A5");
        public static readonly Brush BgRedTint = Brush("#450A0A");

        public static readonly Brush BtnSecondaryBg = Brush("#233044");
        public static readonly Brush BtnSecondaryHover = Brush("#30415A");
        public static readonly Brush BtnSecondaryBorder = Brush("#364761");

        /// <summary>
        /// App-wide styles that can't be set per control in code: slim dark scrollbars (rounded thumb, no arrow buttons)
        /// for every ScrollViewer, list and text box, instead of the light Windows default.
        /// </summary>
        public static void ApplyAppResources(Application app)
        {
            const string xaml = @"
<ResourceDictionary xmlns='http://schemas.microsoft.com/winfx/2006/xaml/presentation'
                    xmlns:x='http://schemas.microsoft.com/winfx/2006/xaml'>
  <Style x:Key='OneLinkScrollThumb' TargetType='Thumb'>
    <Setter Property='OverridesDefaultStyle' Value='True'/>
    <Setter Property='IsTabStop' Value='False'/>
    <Setter Property='Template'>
      <Setter.Value>
        <ControlTemplate TargetType='Thumb'>
          <Border x:Name='Bar' CornerRadius='4' Background='#3A4B66' Margin='2'/>
          <ControlTemplate.Triggers>
            <Trigger Property='IsMouseOver' Value='True'><Setter TargetName='Bar' Property='Background' Value='#52668A'/></Trigger>
            <Trigger Property='IsDragging' Value='True'><Setter TargetName='Bar' Property='Background' Value='#3B82F6'/></Trigger>
          </ControlTemplate.Triggers>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style x:Key='OneLinkScrollPage' TargetType='RepeatButton'>
    <Setter Property='OverridesDefaultStyle' Value='True'/>
    <Setter Property='IsTabStop' Value='False'/>
    <Setter Property='Focusable' Value='False'/>
    <Setter Property='Template'>
      <Setter.Value>
        <ControlTemplate TargetType='RepeatButton'><Border Background='Transparent'/></ControlTemplate>
      </Setter.Value>
    </Setter>
  </Style>
  <Style TargetType='ScrollBar'>
    <Setter Property='OverridesDefaultStyle' Value='True'/>
    <Setter Property='Background' Value='Transparent'/>
    <Setter Property='Width' Value='10'/>
    <Setter Property='MinWidth' Value='10'/>
    <Setter Property='Template'>
      <Setter.Value>
        <ControlTemplate TargetType='ScrollBar'>
          <Border Background='{TemplateBinding Background}' CornerRadius='5'>
            <Track x:Name='PART_Track' IsDirectionReversed='True'>
              <Track.DecreaseRepeatButton><RepeatButton Style='{StaticResource OneLinkScrollPage}' Command='ScrollBar.PageUpCommand'/></Track.DecreaseRepeatButton>
              <Track.Thumb><Thumb Style='{StaticResource OneLinkScrollThumb}' MinHeight='24'/></Track.Thumb>
              <Track.IncreaseRepeatButton><RepeatButton Style='{StaticResource OneLinkScrollPage}' Command='ScrollBar.PageDownCommand'/></Track.IncreaseRepeatButton>
            </Track>
          </Border>
        </ControlTemplate>
      </Setter.Value>
    </Setter>
    <Style.Triggers>
      <Trigger Property='Orientation' Value='Horizontal'>
        <Setter Property='Width' Value='Auto'/>
        <Setter Property='MinWidth' Value='0'/>
        <Setter Property='Height' Value='10'/>
        <Setter Property='MinHeight' Value='10'/>
        <Setter Property='Template'>
          <Setter.Value>
            <ControlTemplate TargetType='ScrollBar'>
              <Border Background='{TemplateBinding Background}' CornerRadius='5'>
                <Track x:Name='PART_Track' IsDirectionReversed='False'>
                  <Track.DecreaseRepeatButton><RepeatButton Style='{StaticResource OneLinkScrollPage}' Command='ScrollBar.PageLeftCommand'/></Track.DecreaseRepeatButton>
                  <Track.Thumb><Thumb Style='{StaticResource OneLinkScrollThumb}' MinWidth='24'/></Track.Thumb>
                  <Track.IncreaseRepeatButton><RepeatButton Style='{StaticResource OneLinkScrollPage}' Command='ScrollBar.PageRightCommand'/></Track.IncreaseRepeatButton>
                </Track>
              </Border>
            </ControlTemplate>
          </Setter.Value>
        </Setter>
      </Trigger>
    </Style.Triggers>
  </Style>
  <Style TargetType='ScrollViewer'>
    <Setter Property='Background' Value='Transparent'/>
  </Style>
</ResourceDictionary>";
            try
            {
                var dict = (ResourceDictionary)System.Windows.Markup.XamlReader.Parse(xaml);
                app.Resources.MergedDictionaries.Add(dict);
            }
            catch (Exception ex)
            {
                // A styling problem must never stop the app; it falls back to the Windows scrollbars.
                System.Diagnostics.Debug.WriteLine("OneLink theme resources failed: " + ex.Message);
                if (ThrowOnResourceError) throw;
            }
        }

        /// <summary>The smoke test sets this so a broken style fails CI instead of being skipped quietly.</summary>
        public static bool ThrowOnResourceError;

        public static SolidColorBrush Brush(string hex)
        {
            var b = (SolidColorBrush)new BrushConverter().ConvertFromString(hex);
            b.Freeze();
            return b;
        }

        public static Style CreateRoundedButtonStyle(Brush normalBg, Brush hoverBg, Brush borderBrush, Brush foreground, double cornerRadius)
        {
            var style = new Style(typeof(Button));
            style.Setters.Add(new Setter(Control.BackgroundProperty, normalBg));
            style.Setters.Add(new Setter(Control.ForegroundProperty, foreground));
            style.Setters.Add(new Setter(Control.BorderBrushProperty, borderBrush));
            style.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(1)));
            style.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(14, 9, 14, 9)));
            style.Setters.Add(new Setter(FrameworkElement.CursorProperty, Cursors.Hand));
            style.Setters.Add(new Setter(Control.FontWeightProperty, FontWeights.SemiBold));

            var template = new ControlTemplate(typeof(Button));
            var borderFactory = new FrameworkElementFactory(typeof(Border));
            borderFactory.Name = "bd";
            borderFactory.SetValue(Border.CornerRadiusProperty, new CornerRadius(cornerRadius));
            borderFactory.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            borderFactory.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            borderFactory.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            borderFactory.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));

            var contentFactory = new FrameworkElementFactory(typeof(ContentPresenter));
            contentFactory.SetValue(ContentPresenter.HorizontalAlignmentProperty, HorizontalAlignment.Center);
            contentFactory.SetValue(ContentPresenter.VerticalAlignmentProperty, VerticalAlignment.Center);
            borderFactory.AppendChild(contentFactory);
            template.VisualTree = borderFactory;

            var hoverTrigger = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hoverTrigger.Setters.Add(new Setter(Border.BackgroundProperty, hoverBg, "bd"));
            template.Triggers.Add(hoverTrigger);

            var disabledTrigger = new Trigger { Property = UIElement.IsEnabledProperty, Value = false };
            disabledTrigger.Setters.Add(new Setter(UIElement.OpacityProperty, 0.55, "bd"));
            template.Triggers.Add(disabledTrigger);

            style.Setters.Add(new Setter(Control.TemplateProperty, template));
            return style;
        }

        public static Button CreatePrimaryButton(string text)
        {
            return new Button
            {
                Content = text,
                Style = CreateRoundedButtonStyle(AccentBlue, AccentBlueHover, AccentBlueHover, Brushes.White, 8)
            };
        }

        public static Button CreateSuccessButton(string text)
        {
            return new Button
            {
                Content = text,
                Style = CreateRoundedButtonStyle(AccentGreenDark, AccentGreen, AccentGreen, Brushes.White, 8)
            };
        }

        public static Button CreateDangerButton(string text)
        {
            return new Button
            {
                Content = text,
                Style = CreateRoundedButtonStyle(AccentRedDark, AccentRed, AccentRed, Brushes.White, 8)
            };
        }

        public static Button CreateSecondaryButton(string text)
        {
            return new Button
            {
                Content = text,
                Style = CreateRoundedButtonStyle(BtnSecondaryBg, BtnSecondaryHover, BtnSecondaryBorder, TextPrimary, 8)
            };
        }

        public static Button CreateGhostButton(string text)
        {
            var btn = new Button
            {
                Content = text,
                Style = CreateRoundedButtonStyle(Brushes.Transparent, BtnSecondaryBg, Brushes.Transparent, TextSecondary, 6)
            };
            btn.Padding = new Thickness(10, 6, 10, 6);
            btn.FontWeight = FontWeights.Medium;
            return btn;
        }

        public static Button CreateNavPill(string text)
        {
            var btn = new Button
            {
                Content = text,
                Padding = new Thickness(14, 7, 14, 7),
                FontSize = 13
            };
            SetNavPillActive(btn, false);
            return btn;
        }

        public static void SetNavPillActive(Button btn, bool active)
        {
            if (active)
                btn.Style = CreateRoundedButtonStyle(AccentBlue, AccentBlueHover, AccentBlue, Brushes.White, 8);
            else
                btn.Style = CreateRoundedButtonStyle(Brushes.Transparent, BtnSecondaryBg, Brushes.Transparent, TextMuted, 8);
        }

        public static TextBox CreateTextBox(double fontSize = 13.5)
        {
            var tb = new TextBox
            {
                Background = BgInput,
                Foreground = TextPrimary,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 8, 10, 8),
                FontSize = fontSize,
                CaretBrush = TextPrimary,
                VerticalContentAlignment = VerticalAlignment.Center
            };
            tb.GotKeyboardFocus += (s, e) => tb.BorderBrush = BorderFocus;
            tb.LostKeyboardFocus += (s, e) => tb.BorderBrush = BorderSubtle;
            return tb;
        }

        public static PasswordBox CreatePasswordBox()
        {
            var pb = new PasswordBox
            {
                Background = BgInput,
                Foreground = TextPrimary,
                BorderBrush = BorderSubtle,
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 8, 10, 8),
                FontSize = 13.5,
                CaretBrush = TextPrimary
            };
            pb.GotKeyboardFocus += (s, e) => pb.BorderBrush = BorderFocus;
            pb.LostKeyboardFocus += (s, e) => pb.BorderBrush = BorderSubtle;
            return pb;
        }

        /// <summary>
        /// Wraps a TextBox with a clean placeholder watermark that disappears as soon as text is entered.
        /// </summary>
        public static Grid CreateInputWithPlaceholder(TextBox tb, string placeholder)
        {
            var grid = new Grid();
            grid.Children.Add(tb);

            var hint = new TextBlock
            {
                Text = placeholder,
                Foreground = Brush("#64748B"),
                FontSize = tb.FontSize,
                Margin = new Thickness(12, 0, 12, 0),
                VerticalAlignment = VerticalAlignment.Center,
                IsHitTestVisible = false
            };
            tb.TextChanged += (s, e) =>
            {
                hint.Visibility = string.IsNullOrEmpty(tb.Text) ? Visibility.Visible : Visibility.Collapsed;
            };
            hint.Visibility = string.IsNullOrEmpty(tb.Text) ? Visibility.Visible : Visibility.Collapsed;
            grid.Children.Add(hint);
            return grid;
        }

        public static CheckBox CreateCheckBox(string text)
        {
            return new CheckBox
            {
                Content = text,
                Foreground = TextSecondary,
                Margin = new Thickness(0, 0, 0, 7),
                VerticalContentAlignment = VerticalAlignment.Center
            };
        }

        public static ComboBox CreateComboBox(string[] items)
        {
            var cb = new ComboBox
            {
                Padding = new Thickness(10, 6, 10, 6),
                Foreground = Brushes.Black,
                Background = Brush("#E2E8F0")
            };
            foreach (string s in items) cb.Items.Add(s);
            cb.SelectedIndex = 0;
            return cb;
        }

        public static Border CreateCard(string title, string subtitle = null, bool highlighted = false)
        {
            var stack = new StackPanel();
            if (!string.IsNullOrEmpty(title))
            {
                stack.Children.Add(new TextBlock
                {
                    Text = title,
                    FontSize = 15,
                    FontWeight = FontWeights.SemiBold,
                    Foreground = TextPrimary
                });
            }
            if (!string.IsNullOrEmpty(subtitle))
            {
                stack.Children.Add(new TextBlock
                {
                    Text = subtitle,
                    FontSize = 12,
                    Foreground = TextMuted,
                    TextWrapping = TextWrapping.Wrap,
                    Margin = new Thickness(0, 3, 0, 12)
                });
            }
            else if (!string.IsNullOrEmpty(title))
            {
                stack.Children.Add(new Border { Height = 10 });
            }

            return new Border
            {
                Background = highlighted ? BgCardHighlight : BgCard,
                BorderBrush = highlighted ? AccentBlue : BorderSubtle,
                BorderThickness = new Thickness(highlighted ? 1.5 : 1),
                CornerRadius = new CornerRadius(10),
                Padding = new Thickness(18),
                Margin = new Thickness(0, 0, 0, 14),
                Child = stack
            };
        }

        public static StackPanel WrapField(string label, UIElement input)
        {
            var sp = new StackPanel();
            sp.Children.Add(new TextBlock
            {
                Text = label,
                FontSize = 11.5,
                FontWeight = FontWeights.Medium,
                Foreground = TextMuted,
                Margin = new Thickness(2, 0, 0, 5)
            });
            sp.Children.Add(input);
            return sp;
        }

        public static Border CreateStatusPill(out TextBlock textBlock)
        {
            textBlock = new TextBlock
            {
                FontSize = 12,
                FontWeight = FontWeights.SemiBold,
                VerticalAlignment = VerticalAlignment.Center
            };
            return new Border
            {
                CornerRadius = new CornerRadius(12),
                BorderThickness = new Thickness(1),
                Padding = new Thickness(10, 4, 10, 4),
                Child = textBlock
            };
        }

        public static Style CreateDarkListBoxItemStyle()
        {
            var style = new Style(typeof(ListBoxItem));
            style.Setters.Add(new Setter(Control.PaddingProperty, new Thickness(12, 10, 12, 10)));
            style.Setters.Add(new Setter(FrameworkElement.MarginProperty, new Thickness(0, 0, 0, 6)));
            style.Setters.Add(new Setter(Control.BackgroundProperty, BgCard));
            style.Setters.Add(new Setter(Control.ForegroundProperty, TextPrimary));
            style.Setters.Add(new Setter(Control.BorderBrushProperty, BorderSubtle));
            style.Setters.Add(new Setter(Control.BorderThicknessProperty, new Thickness(1)));

            var template = new ControlTemplate(typeof(ListBoxItem));
            var bd = new FrameworkElementFactory(typeof(Border));
            bd.Name = "itemBd";
            bd.SetValue(Border.CornerRadiusProperty, new CornerRadius(8));
            bd.SetValue(Border.BackgroundProperty, new TemplateBindingExtension(Control.BackgroundProperty));
            bd.SetValue(Border.BorderBrushProperty, new TemplateBindingExtension(Control.BorderBrushProperty));
            bd.SetValue(Border.BorderThicknessProperty, new TemplateBindingExtension(Control.BorderThicknessProperty));
            bd.SetValue(Border.PaddingProperty, new TemplateBindingExtension(Control.PaddingProperty));
            bd.AppendChild(new FrameworkElementFactory(typeof(ContentPresenter)));
            template.VisualTree = bd;

            var hover = new Trigger { Property = UIElement.IsMouseOverProperty, Value = true };
            hover.Setters.Add(new Setter(Border.BackgroundProperty, Brush("#1D2B44"), "itemBd"));
            template.Triggers.Add(hover);

            var selected = new Trigger { Property = ListBoxItem.IsSelectedProperty, Value = true };
            selected.Setters.Add(new Setter(Border.BackgroundProperty, Brush("#1E3A8A"), "itemBd"));
            selected.Setters.Add(new Setter(Border.BorderBrushProperty, AccentBlueHover, "itemBd"));
            selected.Setters.Add(new Setter(Control.ForegroundProperty, Brushes.White));
            template.Triggers.Add(selected);

            style.Setters.Add(new Setter(Control.TemplateProperty, template));
            return style;
        }
    }
}
