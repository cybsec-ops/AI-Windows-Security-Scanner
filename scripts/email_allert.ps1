$smtp = "smtp.gmail.com"

Send-MailMessage `
-To "your@email.com" `
-From "scanner@email.com" `
-Subject "Threat detected" `
-Body "Check dashboard" `
-SmtpServer $smtp `
-Port 587