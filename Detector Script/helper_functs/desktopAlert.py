#Desktop Notification Function:

# General References: [notify-send man page]

#Import Libraries:
import subprocess
import os

def desktopAlert(alertTitle,alertMsg): #pops up a visible desktop notification so the verdict isn't buried in terminal output
    sudoUser=os.environ.get("SUDO_USER")
    if (sudoUser is not None):
        userId=subprocess.run(["id","-u",sudoUser],capture_output=True,text=True).stdout.strip()
        command=["sudo","-u",sudoUser,"DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/"+userId+"/bus","notify-send","-u","critical",alertTitle,alertMsg]
    else:
        command=["notify-send","-u","critical",alertTitle,alertMsg]
    subprocess.run(command)