class CardError(Exception):
    """The message goes to clients; fix is the local remedy, for the log only."""

    def __init__(self, message: str, fix: str = ''):
        super().__init__(message)
        self.fix = fix
