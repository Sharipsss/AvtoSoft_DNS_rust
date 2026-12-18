//! Presentation-only translations. Worker messages and debug logs stay unchanged.

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub(crate) enum Language {
    #[default]
    English,
    Russian,
}

impl Language {
    pub fn text(self, english: &'static str, russian: &'static str) -> &'static str {
        match self {
            Self::English => english,
            Self::Russian => russian,
        }
    }

    pub fn network_info(self, info: &str) -> String {
        if self == Self::Russian
            && let Some((ssid, password)) = info
                .strip_prefix("Wi-Fi: ")
                .and_then(|info| info.split_once("\nPassword: "))
        {
            return format!("Сеть Wi-Fi: {ssid}\nПароль: {password}");
        }
        info.to_owned()
    }

    pub fn message(self, message: &str) -> String {
        if self == Self::English {
            return message.to_owned();
        }
        // Errors can contain a primary failure and several restoration failures.
        if message.contains('\n') {
            return message
                .lines()
                .map(|line| self.message(line))
                .collect::<Vec<_>>()
                .join("\n");
        }
        for &(english, russian) in MESSAGES {
            if message == english {
                return russian.to_owned();
            }
        }
        for &(english, russian) in CONTEXTS {
            if let Some(detail) = message
                .strip_prefix(english)
                .and_then(|s| s.strip_prefix(": "))
            {
                return format!("{russian}: {}", self.message(detail));
            }
        }
        // Variable Windows diagnostics are preserved verbatim after localized guidance.
        for &(english, russian) in GUIDANCE {
            if message.starts_with(english) {
                return format!(
                    "{russian}\n{}: {message}",
                    self.text("Details", "Технические сведения")
                );
            }
        }
        format!("Сведения системы: {message}")
    }
}

const MESSAGES: &[(&str, &str)] = &[
    (
        "Configuring Internet sharing...",
        "Настройка общего доступа к интернету…",
    ),
    (
        "Windows did not apply the requested Internet sharing bindings",
        "Windows не применила привязку общего доступа к нужному адаптеру.",
    ),
    (
        "Windows did not expose the active Wi-Fi Direct hotspot adapter",
        "Windows не предоставила активный виртуальный Wi-Fi-адаптер точки доступа.",
    ),
    (
        "Cannot identify the hotspot adapter safely: multiple virtual Wi-Fi interfaces are active",
        "Не удалось однозначно определить адаптер точки доступа: активны несколько виртуальных Wi-Fi-интерфейсов.",
    ),
    ("Preparing hotspot...", "Подготовка точки доступа…"),
    (
        "Stopping DNS and restoring network...",
        "Остановка DNS и восстановление сети…",
    ),
    ("Restoring network...", "Восстановление сети…"),
    (
        "Recovering previous network session...",
        "Восстановление предыдущего сеанса…",
    ),
    ("Enabling Wi-Fi...", "Включение Wi-Fi…"),
    (
        "Finding the Internet connection...",
        "Поиск подключения к интернету…",
    ),
    ("Starting Mobile Hotspot...", "Запуск точки доступа…"),
    (
        "Waiting for the hotspot adapter...",
        "Ожидание адаптера точки доступа…",
    ),
    (
        "Allowing hotspot DNS through the firewall...",
        "Настройка брандмауэра для DNS…",
    ),
    ("Starting DNS relay...", "Запуск DNS…"),
    (
        "AvtoSoft is already running. Use the existing application window.",
        "AvtoSoft уже запущен. Используйте открытое окно приложения.",
    ),
    (
        "The network worker stopped unexpectedly. Tap DNS again to recover its changes.",
        "Сетевой процесс неожиданно завершился. Нажмите DNS ещё раз, чтобы восстановить настройки.",
    ),
    (
        "Launch the AvtoSoft executable and accept its Windows administrator prompt to allow automatic hotspot setup.",
        "Запустите AvtoSoft и подтвердите запрос прав администратора Windows для автоматической настройки точки доступа.",
    ),
    (
        "Automatic Mobile Hotspot setup requires Windows 10/11",
        "Для автоматической настройки точки доступа требуется Windows 10 или 11.",
    ),
    (
        "No Internet connection is available to share",
        "Нет подключения к интернету для раздачи. Подключите компьютер к интернету и повторите попытку.",
    ),
    (
        "No available Wi-Fi radio can be enabled. A hardware switch, disabled adapter or system policy may be blocking it.",
        "Не удалось включить Wi-Fi. Проверьте аппаратный переключатель, состояние адаптера и ограничения системы.",
    ),
    (
        "Windows network operation timed out",
        "Истекло время ожидания сетевой операции Windows.",
    ),
    (
        "Hotspot idle-timeout change timed out",
        "Истекло время ожидания настройки тайм-аута точки доступа.",
    ),
    (
        "Windows did not apply the requested hotspot idle timeout",
        "Windows не применила настройку тайм-аута точки доступа.",
    ),
    ("Setup cancelled", "Настройка отменена."),
    (
        "Cannot restore the previous hotspot: its network adapter is unavailable. Reconnect it and tap DNS again.",
        "Не удалось восстановить предыдущую точку доступа: сетевой адаптер недоступен. Подключите его и нажмите DNS ещё раз.",
    ),
    (
        "Another AvtoSoft network session is running on this computer",
        "На этом компьютере уже запущен другой сетевой сеанс AvtoSoft.",
    ),
    (
        "Invalid recovery directory",
        "Некорректный каталог восстановления.",
    ),
    ("Invalid recovery path", "Некорректный путь восстановления."),
    (
        "Unsupported network recovery state version",
        "Версия сохранённых сетевых настроек не поддерживается.",
    ),
    (
        "A firewall rule with AvtoSoft's name already exists and belongs to another application",
        "Правило брандмауэра с именем AvtoSoft уже используется другим приложением.",
    ),
    (
        "Windows Mobile Hotspot is busy with another operation",
        "Точка доступа Windows занята другой операцией. Повторите попытку позже.",
    ),
    (
        "Windows cannot determine the Mobile Hotspot state",
        "Windows не может определить состояние точки доступа.",
    ),
    (
        "Hotspot session is unavailable",
        "Сеанс точки доступа недоступен.",
    ),
    (
        "Hotspot manager unavailable",
        "Управление точкой доступа недоступно.",
    ),
    (
        "Windows stopped Mobile Hotspot. DNS has been stopped and the network is being restored.",
        "Windows остановила точку доступа. DNS остановлен, сетевые настройки восстанавливаются.",
    ),
    (
        "Windows could not stop Mobile Hotspot",
        "Windows не удалось остановить точку доступа.",
    ),
    (
        "Windows returned no Wi-Fi interface list",
        "Windows не вернула список адаптеров Wi-Fi.",
    ),
    (
        "Invalid Windows Wi-Fi interface count",
        "Windows вернула некорректное число адаптеров Wi-Fi.",
    ),
    (
        "Invalid Windows Wi-Fi radio state",
        "Некорректное состояние радиомодуля Wi-Fi.",
    ),
    (
        "Truncated Windows Wi-Fi radio state",
        "Windows вернула неполные данные о радиомодуле Wi-Fi.",
    ),
    (
        "Windows Wi-Fi radio did not reach the requested state",
        "Радиомодуль Wi-Fi не перешёл в нужное состояние.",
    ),
    (
        "No static DNS records configured",
        "Во встроенных настройках отсутствуют статические записи DNS.",
    ),
    (
        "Cannot build DNS readiness probe",
        "Не удалось сформировать запрос проверки DNS.",
    ),
    (
        "Windows did not route the DNS readiness query to AvtoSoft. Another DNS service may own port 53; setup was rolled back.",
        "Проверочный запрос DNS не дошёл до AvtoSoft. Возможно, порт 53 занят другой службой DNS. Изменения отменены.",
    ),
    (
        "timeout_seconds must be greater than zero and at most 60",
        "Встроенный параметр timeout_seconds должен быть больше 0 и не превышать 60.",
    ),
    (
        "Configure a valid upstream IPv4 address and nonzero port",
        "Во встроенных настройках укажите корректный IPv4-адрес DNS-сервера и ненулевой порт.",
    ),
    (
        "The upstream resolver must not point back to this relay",
        "Вышестоящий DNS-сервер не должен указывать на само приложение.",
    ),
    (
        "Cannot find application directory",
        "Не удалось определить каталог приложения.",
    ),
];

const CONTEXTS: &[(&str, &str)] = &[
    (
        "Inspect Internet sharing",
        "Не удалось проверить общий доступ к интернету",
    ),
    (
        "Back up Internet sharing",
        "Не удалось сохранить исходные настройки общего доступа",
    ),
    (
        "Restore Internet sharing",
        "Не удалось восстановить настройки общего доступа",
    ),
    (
        "Read hotspot idle timeout",
        "Не удалось прочитать настройку автоотключения точки доступа",
    ),
    (
        "Cannot select Mobile Hotspot connection",
        "Не удалось выбрать подключение и адаптер для точки доступа",
    ),
    ("Network cleanup", "Восстановление сети"),
    (
        "Cannot check application lock",
        "Не удалось проверить блокировку приложения",
    ),
    (
        "Cannot create application lock",
        "Не удалось создать блокировку приложения",
    ),
    (
        "Cannot start network setup",
        "Не удалось запустить настройку сети",
    ),
    ("Windows operation status", "Состояние операции Windows"),
    ("Windows network operation", "Сетевая операция Windows"),
    (
        "Change hotspot idle timeout",
        "Изменение тайм-аута точки доступа",
    ),
    (
        "Initialize Windows networking",
        "Инициализация сети Windows",
    ),
    (
        "Save network recovery state",
        "Сохранение сетевых настроек для восстановления",
    ),
    (
        "Commit network recovery state",
        "Запись сетевых настроек для восстановления",
    ),
    (
        "Read network recovery state",
        "Чтение сетевых настроек для восстановления",
    ),
    ("Read DNS firewall rule", "Чтение правила DNS в брандмауэре"),
    (
        "Allow hotspot DNS through Windows Firewall",
        "Разрешение DNS в брандмауэре Windows",
    ),
    (
        "Check Mobile Hotspot support",
        "Проверка поддержки точки доступа",
    ),
    (
        "Open Windows Mobile Hotspot",
        "Доступ к точке доступа Windows",
    ),
    (
        "Remove DNS firewall rule",
        "Удаление правила DNS из брандмауэра",
    ),
    (
        "Restore hotspot timeout",
        "Восстановление тайм-аута точки доступа",
    ),
    ("Windows Wi-Fi", "Wi-Fi Windows"),
    (
        "Invalid embedded configuration",
        "Некорректная встроенная конфигурация",
    ),
    (
        "Duplicate hostname (case-insensitive)",
        "Повторяющееся имя узла без учёта регистра",
    ),
    ("Invalid static hostname", "Некорректное имя узла"),
    ("Cannot open debug log", "Не удалось открыть журнал отладки"),
];

const GUIDANCE: &[(&str, &str)] = &[
    (
        "Windows cannot start Mobile Hotspot on this connection (",
        "Windows не может запустить точку доступа для этого подключения. Адаптер Wi-Fi или политика системы не поддерживает раздачу интернета.",
    ),
    (
        "Windows could not start Mobile Hotspot (",
        "Windows не удалось запустить точку доступа. Проверьте подключение к интернету и адаптер Wi-Fi.",
    ),
    (
        "Windows did not create the hotspot adapter at ",
        "Windows не создала адаптер точки доступа с нужным адресом. Изменения отменены.",
    ),
    (
        "Turn on Windows Mobile Hotspot, then try again.",
        "Не удалось найти адаптер точки доступа с нужным адресом. Проверьте поддержку мобильного хот-спота Windows и повторите попытку.",
    ),
    (
        "Cannot start DNS on ",
        "Не удалось запустить DNS. Закройте другие DNS-серверы и проверьте состояние точки доступа Windows.",
    ),
];

#[cfg(test)]
mod tests {
    use super::Language;

    #[test]
    fn switching_language_preserves_credentials_and_worker_diagnostics() {
        let info = "Wi-Fi: Password: мой Wi-Fi\nPassword: Password: Wi-Fi: секрет🔑";
        assert_eq!(Language::English.network_info(info), info);
        assert_eq!(
            Language::Russian.network_info(info),
            "Сеть Wi-Fi: Password: мой Wi-Fi\nПароль: Password: Wi-Fi: секрет🔑"
        );
        let error = "Cannot start network setup: Access denied (0x80070005)\nNetwork cleanup: Windows could not stop Mobile Hotspot";
        assert_eq!(Language::English.message(error), error);
        let translated = Language::Russian.message(error);
        assert!(translated.contains("Не удалось запустить настройку сети"));
        assert!(translated.contains("Access denied (0x80070005)"));
        assert!(
            translated
                .contains("Восстановление сети: Windows не удалось остановить точку доступа.")
        );
    }
}
