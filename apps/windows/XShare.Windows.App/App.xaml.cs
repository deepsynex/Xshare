using Microsoft.UI.Xaml;

namespace XShare.Windows.App;

public partial class App : Application
{
    private Window? _window;

    public App()
    {
        InitializeComponent();
        UnhandledException += (_, e) =>
        {
            try
            {
                string dir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData), "XShare");
                Directory.CreateDirectory(dir);
                File.AppendAllText(Path.Combine(dir, "ui_crash.log"), $"{DateTime.Now:O} {e.Exception}\n");
            }
            catch { }
        };
    }

    protected override void OnLaunched(LaunchActivatedEventArgs args)
    {
        _window = new MainWindow();
        _window.Activate();
    }
}
