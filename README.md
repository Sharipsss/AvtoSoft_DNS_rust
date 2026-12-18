# AvtoSoft DNS

## Что делает приложение

AvtoSoft DNS — это приложение для Windows, которое раздаёт интернет с компьютера через мобильный хот-спот и работает как DNS-ретранслятор для подключённых устройств.

Оно перенаправляет запросы к выбранным доменам Geely и Xchanger на заданный IPv4-адрес, а остальные DNS-запросы пересылает вышестоящему DNS-серверу. Одна кнопка включает Wi-Fi, запускает хот-спот, настраивает брандмауэр и проверяет готовность DNS.

## Как пользоваться

Вам понадобятся Windows 10 версии 1607 или новее либо Windows 11 (x64), подключение к интернету и Wi-Fi-адаптер с поддержкой мобильного хот-спота.

1. Скачайте `avtosoft-dns.exe` со страницы [релизов](https://github.com/Sharipsss/AvtoSoft_DNS_rust/releases/latest).
2. Запустите приложение и подтвердите запрос Windows на предоставление прав администратора.
3. Выберите **ENG** или **RUS** в правом верхнем углу. Нажмите кнопку DNS и дождитесь надписи **DNS ON** / **DNS ВКЛ**.
4. Подключите головное устройство автомобиля к хот-споту, используя имя сети Wi-Fi и пароль, указанные в приложении.
5. Перезагрузите головное устройство.
6. Когда ADB включится, нажмите кнопку ещё раз или закройте окно, чтобы остановить DNS и восстановить сетевые настройки, изменённые приложением.

Отдельный файл конфигурации и ручная настройка хот-спота, DNS или брандмауэра не требуются. Приложение проверяет привязку общего доступа к интернету к адаптеру хот-спота и при необходимости исправляет её с сохранением исходных настроек для восстановления.

## Как собрать

Установите стабильную версию Rust с набором инструментов Windows MSVC x64 и Visual Studio Build Tools с рабочей нагрузкой **«Разработка классических приложений на C++»**, включая Windows SDK.

```powershell
git clone https://github.com/Sharipsss/AvtoSoft_DNS_rust.git
cd AvtoSoft_DNS_rust
cargo build --locked --release
```

Исполняемый файл будет создан по пути `target/release/avtosoft-dns.exe`.

Чтобы изменить адрес прослушивания, вышестоящий DNS-сервер или правила перенаправления доменов, отредактируйте `assets/config.json` перед сборкой. Эти настройки встраиваются в исполняемый файл; для их изменения потребуется повторная сборка.

# AvtoSoft DNS

## What it does

AvtoSoft DNS is a Windows app that shares your PC's Internet connection through Mobile Hotspot and runs a DNS relay for connected devices.

It redirects selected Geely and Xchanger hostnames to a configured IPv4 address and forwards other DNS queries to an upstream resolver. One button handles Wi-Fi, hotspot startup, firewall setup, and DNS readiness checks.

## How to use

You need Windows 10 version 1607 or later, or Windows 11 (x64), an Internet connection, and a Wi-Fi adapter that supports Mobile Hotspot.

1. Download `avtosoft-dns.exe` from [Releases](https://github.com/Sharipsss/AvtoSoft_DNS_rust/releases/latest).
2. Launch it and accept the Windows administrator prompt.
3. Choose **ENG** or **RUS** in the top-right corner. Click the DNS button and wait for **DNS ON** / **DNS ВКЛ**.
4. Connect your vehicle's head unit to the hotspot using the Wi-Fi name and password displayed in the app.
5. Reboot the head unit.
6. When ADB is on, click the button again, or close the window, to stop DNS and restore the network settings changed by the app.

No separate configuration file or manual hotspot, DNS, or firewall setup is needed. The app checks that Internet Connection Sharing uses the hotspot adapter and repairs its binding when necessary, saving the original settings for restoration.

## How to build

Install stable Rust with the Windows MSVC x64 toolchain and Visual Studio Build Tools with the **Desktop development with C++** workload, including the Windows SDK.

```powershell
git clone https://github.com/Sharipsss/AvtoSoft_DNS_rust.git
cd AvtoSoft_DNS_rust
cargo build --locked --release
```

The executable is created at `target/release/avtosoft-dns.exe`.

To change the listener, upstream resolver, or hostname overrides, edit `assets/config.json` before building. These settings are embedded in the executable; changing them requires rebuilding.
