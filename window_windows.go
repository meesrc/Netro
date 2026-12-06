package main

// freeWindowInTray: closing the window closes it for real, and with it the
// WebView2 processes behind it (measured: about 300 MB of the 350 MB the app
// has in use while its window exists). The tray opens a new one.
const freeWindowInTray = true
