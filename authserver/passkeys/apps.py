from django.apps import AppConfig


class PasskeysApp(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'passkeys'

    def ready(self) -> None:
        from passkeys import algorithms
        # a typo in PASSKEY_DISABLED_ALGORITHMS must not silently leave an algorithm enabled
        algorithms.check_settings()
