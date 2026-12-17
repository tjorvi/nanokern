"""What freecad-python has FreeCAD run: the file in $SCRIPT, and then the end."""
import os
import sys
import traceback

import FreeCAD

# FreeCAD shows what a script prints in a window of its own.
sys.stdout = sys.stderr = os.fdopen(os.dup(1), "w", buffering=1)
# A picture taken just after a change of view would show the camera on its way.
FreeCAD.ParamGet("User parameter:BaseApp/Preferences/View").SetBool("UseNavigationAnimations", False)
script = os.environ["SCRIPT"]
status = 0
try:
    with open(script) as file:
        exec(compile(file.read(), script, "exec"), {"__name__": "__main__", "__file__": script})
except SystemExit as end:
    status = end.code if isinstance(end.code, int) else int(end.code is not None)
except BaseException:
    traceback.print_exc()
    status = 1
sys.stdout.flush()
os._exit(status)
