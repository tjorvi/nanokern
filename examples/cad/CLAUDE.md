FreeCAD and headless Blender are installed. There is no screen and no GPU.

- `freecad-python FILE` runs a Python script in FreeCAD's GUI on a virtual display, so FreeCADGui works. It takes about 10 seconds to start. Use it for pictures.
- `FreeCADCmd FILE < /dev/null` runs a script without the GUI, which is faster.
- `blender-headless -b --python FILE` runs a script in Blender.
- A picture: `v = FreeCADGui.getDocument(doc.Name).ActiveView; v.viewIsometric(); v.fitAll(); FreeCADGui.updateGui(); v.saveImage("/work/iso.png", 1000, 700, "White")`. Look at it with the Read tool.
- FreeCAD's units are millimetres.
