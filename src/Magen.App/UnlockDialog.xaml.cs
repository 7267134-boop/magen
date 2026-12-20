namespace Magen.App;

using System.Windows;
using System.Windows.Input;

public partial class UnlockDialog : Window
{
    public string Password { get; private set; } = string.Empty;

    public UnlockDialog(string? prompt = null)
    {
        InitializeComponent();
        if (!string.IsNullOrWhiteSpace(prompt))
            PromptText.Text = prompt;
        Loaded += (_, _) => PwdBox.Focus();
    }

    private void Ok_Click(object sender, RoutedEventArgs e)
    {
        Password = PwdBox.Password;
        DialogResult = true;
    }

    private void Cancel_Click(object sender, RoutedEventArgs e)
    {
        DialogResult = false;
    }

    private void PwdBox_KeyDown(object sender, KeyEventArgs e)
    {
        if (e.Key == Key.Enter)
        {
            Password = PwdBox.Password;
            DialogResult = true;
        }
        else if (e.Key == Key.Escape)
        {
            DialogResult = false;
        }
    }
}
