import idaapi


def PLUGIN_ENTRY():
    # HappyIDA is a Hex-Rays pseudocode UI plugin: hooks, actions, context
    # menus. There is nothing for it to do without a GUI, and importing it
    # outside one is fatal rather than merely useless.
    #
    # `ida_happy` pulls in `ida_settings`, which imports PyQt5 at module
    # scope. In a non-GUI IDA (idat, or idalib via `import idapro`) IDA's own
    # PyQt5 compatibility shim answers that import by showing a deprecation
    # dialog:
    #
    #     <IDA>/python/PyQt5/__init__.py:6    utils.confirm_decision()
    #     <IDA>/python/PyQt5/utils.py:119     msg_box = QMessageBox()
    #
    # Constructing a QWidget with no QApplication calls qFatal(), so the whole
    # IDA process dies with SIGABRT during plugin load -- before init() is ever
    # reached. Hence: check for the GUI here, and import nothing until we have
    # one.
    if not idaapi.is_idaq():
        return idaapi.PLUGIN_SKIP

    from ida_happy import HappyIDAPlugin

    return HappyIDAPlugin()
