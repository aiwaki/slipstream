# Routing Research Notes

<a id="desktop-236-pc"></a>
## Windows Desktop 236 · Проверка сборки на физическом ПК 20 декабря

Временная копия сборки 236 совпала с установщиком по всем 12 файлам.
До запуска Slipstream Windows curl подключился к обоим серверам Discord
по TCP, но за 12 секунд не получил ни одного байта стикера. При повторном
замере TLS не завершился за 8 секунд. Контрольный запрос к example.com
получил HTTP 200. Все пять IPv4-адресов каждого сервера Discord шли через
физический адаптер. У стороннего Geph были активные TCP-соединения.

Системный компонент из 236 выполнил четыре запроса к одному адресу CDN
без Wintun. Служб zapret и WinDivert и процессов winws до и после
проверки не было. При первом запросе Relay за 18 секунд не получил
данных. Flight дважды загрузил по 471 047 байт за 224 и 227 мс с верной
SHA-256. Последний запрос Relay оборвался внутри TLS-записи за 3,242 с.
См. `desktop236/direct-pre-install.log` и `desktop236/pc236-flight.log`.
Этот опыт сравнивает два маршрута до запуска клиента Discord.

Затем запустили `--trial-adaptive-pair` из той же сборки и проверили
галерею Edge в одноразовом профиле через `-BothSites -PreviewGallery
-ScopedGallery`. Для каждого из десяти сочетаний имени и IP сработал
Flight. Галерея прошла проверку 16 из 16 изображений с CDN и 13 из 13
с зеркала. Для каждой копии анимации проверены хеш и все 25 кадров.
Из 14 соединений 14 прошли локально, счётчики Geph и ошибок передачи
равны нулю. Программа удалила адаптер и подтвердила возврат исходных
маршрутов. См. `desktop236/pc236-gallery.log`.

В длинном тесте `--trial-discord-desktop` Edge дважды открыл все 29
изображений в новых профилях, на 8,79 и 40,29 с после готовности.
Системная проверка подтвердила 17 из 17 файлов. До и после обновления
решений для обоих серверов совпали SHA-256 всех четырёх пар анимаций.
Из 58 соединений 58 прошли локально, ошибок передачи не было.

**Общий результат длинного теста — ошибка, код 1.** В этом запуске
без приложения Discord curl получил ожидаемые ответы от обоих узлов.
Три соединения с `discord.com` и одно с `gateway.discord.gg` прошли
обычным путём. Для [специальной проверки](DECISIONS.md#windows-desktop-174)
нужны два отдельных события передачи соединений с внешним именем ECH.
Оба счётчика остались нулевыми. Проверка очистки Wintun прошла,
исходные маршруты восстановлены. После выхода отдельный процесс
`--check-discord-idle` подтвердил отсутствие адаптера, тестового адреса
и конфликта WinDivert. См. `desktop236/pc236-session.log` и
`desktop236/pc236-idle.log`.

На 235 галерею открывали при действующем режиме Discord из трея.
В этом опыте 236 использовала временные маршруты отдельных IPv4-адресов.
Результат показывает, что набор картинок доступен через адаптивный
маршрут. Загрузку в окне Discord и одновременную работу со звонком
нужно проверить в установленном приложении.

<a id="desktop-236-flight"></a>
## Windows Desktop 236 · Проверка Flight перед объединением со звонками

17 декабря на физическом ПК x64 сравнили четыре последовательные
загрузки одного публичного стикера с одного адреса `cdn.discordapp.com`.
Использовали системный компонент 235 и проверенные файлы драйвера
во временной папке, без Wintun и без запущенного Discord.

| Порядок | Маршрут | Время | Получено из 471 047 байт |
|---|---|---|---|
| 1 | Relay | 5,256 с | 24 481, обрыв внутри TLS-записи |
| 2 | Flight | 1,640 с | 471 047, SHA-256 совпал |
| 3 | Flight | 1,762 с | 471 047, SHA-256 совпал |
| 4 | Relay | 5,346 с | 24 576, обрыв внутри TLS-записи |

После проверки не осталось службы WinDivert и временных файлов.
Контрольные значения маршрутов IPv4, DNS и прокси пользователя SSH
совпали с исходными. Работал отдельный процесс Geph без активных
TCP-соединений на момент проверки. Полную изоляцию не подтверждаем.
Журналы находятся в `engine-native/continuity/desktop236/` в файлах
`before.log`, `comparison.log` и `control-clean.log`.

Это воспроизводит обрыв на одном адресе и подтверждает выбор кандидата
для [режима из трея](DECISIONS.md#windows-desktop-paired-media).
Чтобы проверить саму интеграцию, нужны новые ответы через процесс
Discord, обе медиаплощадки, декодированные кадры и контроль остановки.

<a id="desktop-235-live"></a>
## Windows Desktop 235 · Стикеры в сеансе из трея, 17 декабря

На физическом ПК x64 пользователь установил 235 и запустил Discord из
трея. Хеши всех девяти файлов совпали. В 10:34:46 запустился прокси.
За двумя закрытиями Gateway последовал READY в 10:36:31, через 105 с.
Одинаковые PID и времена запуска трея, системного компонента и прокси
наблюдались до и после пятой минуты. Перезапуска между замерами не было.
Причина двух закрытий не установлена.

| Проверка | cdn.discordapp.com | media.discordapp.net |
|---|---|---|
| Анимация из 471 047 байт, первый GET через системный адаптер | 23 229 | 23 595 |
| Повторный GET той же анимации, HTTP 200 и ошибка чтения curl 56 | 23 590 | 23 630 |
| Миниатюра того же стикера WebP | 6 114 байт, SHA-256 совпал | 6 114 байт, SHA-256 совпал |
| Встроенная галерея до и после 300 с | 2 из 16 в обоих запусках | 2 из 13 в обоих запусках |

Две аватарки PNG декодировались. Сжатый Wave распаковался до 173 015 байт,
без сжатия загрузились 23 262 байта. В обычном Edge при параллельной
загрузке 12 из 12 миниатюр CDN ещё ожидали ответа к концу замера
как в стандартном режиме, так и с выключенным HTTP/2 в тестовом профиле.

[Галерея](../crates/slipstream-windows-adapter/src/bin/preview/browser/gallery.rs)
запускалась из установленного пакета с отдельным профилем Edge и
собственным прокси. Отображение внутри Discord по SSH не подтверждено.
Его [прокси](../crates/slipstream-windows-adapter/src/bin/preview/main.rs)
отклоняет чужие процессы. Сбросы внешних запросов к этому порту исключены
из результатов. Журнал клиента за этот интервал не содержал результатов
загрузки с обоих доменов.

Все пять IPv4-адресов каждого домена шли через адаптер Slipstream.
Ни один маршрут не был /32. [Счётчик system_media](../crates/slipstream-windows-adapter/src/bin/preview/relay/system_media.rs)
требует точный /32. Его нулевое значение не доказывает отсутствие
трафика на адаптере. Галерея зарегистрировала 14 и 15 локальных
соединений, через встроенный Geph — 0. В системе оставался отдельный
процесс Geph. При замере у него не было установленных TCP-соединений
и слушающих портов, но строгая проверка изоляции требует его отсутствия.
Службы zapret, WinDivert и WinDivert14 отсутствовали.

Локальные результаты в `engine-native/continuity/desktop235/live-dec17/` —
`identity.log`, `connections.log`, `gateway-end.log`, `renderer-counts.log`,
`transport-first.log`, `size-second.log`, `sizes.log`, `first-gallery.log`,
`after-300-gallery.log`, `short.log` и `long.log`.

<a id="desktop-235-routes"></a>
### Чем отличаются маршруты Discord в 201, 203 и 235

| Запуск на физическом ПК | Как выбиралась обработка | Что удалось загрузить |
|---|---|---|
| 187 и [201](#x64-media-201) | Проверка каждого адреса обоих доменов, 10 из 10 решений `Flight`, точные маршруты /32 | По две полные галереи, 29 из 29. В 187 системный обработчик принял 14 из 14 соединений за запуск, в 201 — 28 из 28 |
| [203](#x64-media-203) с открытым Discord | Тот же выбор `Flight` для 10 пар домен–адрес, отдельная проверка в чистом Edge | 29 из 29, передано 28 из 28 соединений. Системная проверка в целом не прошла |
| [230](#x64-gateway-230) | Общий системный режим с поддержкой звонков | READY через 7 с. Галерею не проверяли |
| [235 из трея](#desktop-235-live) | Общие маршруты IPv4 через Wintun, без предварительного выбора обработчика медиа | 4 из 29 дважды. Прокси не передал обработку медиа ни для одного из 14 и 15 соединений |
| 235, только локальный прокси галереи | Системный режим выключен, 0 маршрутов Slipstream | 5 из 29. Обе анимации завершились ошибкой, 28 локальных соединений |

Общий режим испытывали уже в [220](#x64-voice-220). В [225](#x64-voice-225)
появился отдельный режим для звонков, в [226](#x64-voice-226)
[запуск из Проводника](../scripts/windows-preview/discord_voice.cmd)
стал использовать его. Трей унаследовал этот путь в `b89f289c0`.
Между `5645b4246`, `3121c5d00` и `4ad9fbca2` исходники галереи и
проверки /32 совпадают.

1. В [прежнем режиме](../crates/slipstream-windows-adapter/src/bin/system/main.rs)
   для двух доменов [подбор](../crates/slipstream-windows-adapter/src/bin/system/media_engine/native.rs)
   проверяет полную загрузку и привязывает решение к домену и адресу.
   Подбор требует именно согласованного набора /32.
2. При [запуске из трея](../crates/slipstream-windows-adapter/src/bin/system/runtime.rs)
   ветка контроллера пропускает этот подбор. Нет ни `gateway.verified`,
   ни `desktop.link`. В установщике есть Wintun, но нет DLL и драйвера
   WinDivert из [экспериментального комплекта](../crates/slipstream-windows-adapter/src/bin/system/media_engine/stage.rs).
3. [Проверка сокета](../crates/slipstream-windows-adapter/src/bin/preview/relay/system_media.rs)
   влияет на [решение прокси](../crates/slipstream-windows-adapter/src/bin/preview/relay.rs).
   Без точного маршрута остаётся `Adaptive`. При распознанном имени
   системный компонент тоже выбирает обработку самостоятельно.
   Расширять проверку /32 до любого маршрута адаптера нельзя. Получатель
   в таком режиме не имеет проверенного решения для этой пары.

**Контроль без Wintun.** После закрытия Discord и системного компонента
остался трей. Все девять файлов 235 совпали. В четырёх последовательных
загрузках на один адрес CDN (`--compare-discord-media --both-orders`)
маршруты не менялись. Первая и последняя попытки без обработки оборвались
на TLS. Две промежуточные через обычную обработку получили 23 634 и
23 590 из 471 047 байт. Обе остановились внутри записи TLS.
Отдельный замер `--check-discord-media` остановился на границе записей
после 23 589 байт тела. Все 28 852 байта, прочитанные из сокета вместе
со служебными данными, переданы дальше. Следующих данных не было 17,7 с.
В отдельном контроле прямой curl за 12 с не получил даже заголовков
для четырёх запросов к двум доменам. Процесс внешнего Geph оставался
запущен, при контрольных замерах активных TCP-соединений не было.

Обрыв воспроизводится и с одним прокси. Место остановки передачи
за пределами сокета неизвестно. Для повторной проверки `Flight`
нужно сравнить его с обычным прокси на одном адресе и файле за
один сеанс. Затем отдельно проверить оба домена и кадры анимации.

Журналы в `engine-native/continuity/` — `compare187.log`, `cold201.log`,
`gallery201-33.log`, `gallery201-69.log`, `cold203.log` и
`after-window203-verified.log`. В `desktop235/route-comparison/` —
`status.log`, `direct-and-scoped.log`, `paired.log` и `standalone.log`.

<a id="desktop-234"></a>
## Windows Desktop 234 · Незавершённый ответ HTTPS

В [системном режиме](../crates/slipstream-windows-adapter/src/bin/system/runtime.rs)
обычные сайты после открытия сокета попадали в двустороннее копирование.
Проверка границ TLS, которая уже была в браузерном режиме, здесь не работала.
Локальный сервер объявил два байта данных, передал один и закрыл соединение.
До исправления счётчик неполных ответов оставался на нуле. Если сервер
оставался подключённым, проверка истекала через 17 секунд.

В [повторном тесте](../crates/slipstream-windows-adapter/src/bin/preview/relay/tests/desktop_direct.rs)
первый сценарий дал ровно одну ошибку. Во втором сработал 12-секундный
таймер. Параллельное соединение с целой записью после паузы в 13 секунд
приняло ещё одну. Тесты проверяют границы зашифрованных записей. Обрыв
между целыми записями может оставить страницу неполной и остаться незаметным.
Связь с конкретным сайтом или с прошлым сбоем Codex не установлена.
[Границы изменения](DECISIONS.md#windows-desktop-direct).

В отдельном тесте на локальном сервере первое согласование TLS оборвалось
посреди записи. Клиент сам открыл второе соединение с тем же именем и по
TLS 1.3 получил все 524 288 байт. SHA-256 совпал с эталоном. Этот тест
проверяет повторное подключение без Wintun и внешней сети. Slipstream
не отправлял запрос повторно за клиента.

**Контрольная загрузка Discord на физическом ПК.** На сборке 234 команда
`--check-discord-media` через локальный прокси без системного режима
получила 24 474 из 471 047 байт стикера. Прокси передал клиенту все
29 774 байта, которые успел прочитать из сокета, включая заголовки и
данные TLS. Клиент ждал продолжения незавершённой записи 5 005 мс
и прервал чтение. Место потери данных по этому замеру определить нельзя.
Geph был выключен, zapret и WinDivert не обнаружены. Маршруты не менялись.
Изменение для обычных сайтов не затрагивает Discord. Для сравнения нужен
[запуск из трея](TROUBLESHOOTING.md#private-windows-x64-desktop).
Локальные журналы в `engine-native/continuity/desktop234` — `compare-233.log`,
`https.log` и `standalone-media.log`.

<a id="windows-zapret-map"></a>
## Windows · Что есть в zapret и чего не хватает Slipstream

16 декабря 2026 года. Срез Slipstream `8a58ba8d4`, ветка `codex/windows-desktop`.
[Порядок работ и критерии приёмки](ROADMAP.md#windows-voice-plan).

**Где зависает звонок.** В [режиме медиа](#x64-voice-217) запросы
Discord уходили напрямую через Wi-Fi. [В системном режиме](#x64-voice-220)
они прошли через Wintun. Смена локального порта сработала четыре раза,
но ни одного ответа на запрос определения адреса подтвердить не удалось.
[В проверке 223](#x64-voice-223) все 18 отправок за три попытки
видны и на Wintun, и на Wi-Fi. Ответов от выбранного сервера на Wi-Fi
за эти интервалы не видно. Точное место потери пока неизвестно.

### Что и с чем сравнивали

Под названием zapret встречаются исходники движка, готовые программы и
сборки с правилами. Версии у них разные. Проверка охватывает состав
архивов, исходники ключевых подсистем, **все 43 профиля** двух выпусков
Flowseal, скрипты службы и тестов. Это статическое сравнение. Профили
не запускали. Внутренности сторонних бинарников не декомпилировали.

| Источник | Что установлено |
|---|---|
| [Flowseal 1.9.6](https://github.com/Flowseal/zapret-discord-youtube/releases/tag/1.9.6) на физическом ПК x64 | Через SSH сверили по SHA-256 37 путей из ZIP. 35 совпали, включая все 19 профилей, движок, драйвер и `service.bat`. Отличается `lists/list-general.txt`, отсутствует `utils/check_updates.enabled`. На момент сверки процессов winws и winws2 не было. Какая ветка помогла в ранее успешном звонке, неизвестно. |
| [zapret v72.9](https://github.com/bol-van/zapret/releases/tag/v72.9) и [v72.13](https://github.com/bol-van/zapret/releases/tag/v72.13) | Четыре компонента x64 из 1.9.6 совпали с v72.9, включая `winws.exe`. [Проверка архивов](../scripts/windows-preview/prepare_packet_check.py). Код распознавания запроса Discord совпадает в обеих версиях. Проверка длины STUN в v72.13 изменилась. |
| [Flowseal 2.0.0](https://github.com/Flowseal/zapret-discord-youtube/releases/tag/2.0.0) | 71 файл в релизном ZIP. Содержимое сверено с тегом с учётом переносов строк. 24 профиля. `winws2.exe`, WinDivert DLL, драйвер и Cygwin DLL побайтно совпали с [zapret2 v1.0.7](https://github.com/bol-van/zapret2/releases/tag/v1.0.7). |
| [zapret2 v1.0.9](https://github.com/bol-van/zapret2/releases/tag/v1.0.9) | Отдельно проверены исходники из тега и релиза. В этом выпуске есть [фильтры приложений Windows](https://github.com/bol-van/zapret2/blob/v1.0.9/nfq2/applist.c). В исходниках v1.0.7 этого модуля нет. |
| [Официальный Windows bundle](https://github.com/bol-van/zapret-win-bundle/blob/12ca9245f2bac518ad412268e1387698f12e89d5/readme.md) | Ещё одна поставка. По дереву и описанию включает оба поколения, примеры, Cygwin и обе версии blockcheck. Отдельные условия для ARM64. Её состав нельзя приписывать папке Flowseal на ПК. |
| Slipstream | [Установщик](../scripts/windows-preview/build.py) содержит Browser Preview и Status. [System Preview](../scripts/windows-preview/build_system.py) поставляется отдельно с Wintun. [Частная сборка x64](../scripts/windows-preview/prepare_media_engine.py) добавляет собственный обработчик с WinDivert. В звонке работал [комплект 206](#x64-voice-206). Наличие функции в этой сборке ещё не означает, что она доступна из установщика. |

### Сколько разных вариантов действительно проверять

В 1.9.6 сравнили строки распознавания Discord/STUN побайтно. В 2.0.0
взяли блок от имени соответствующего правила до начала следующего,
убрали пустые строки и пробелы по краям строк. Учитывали все действия
блока. Полученные группы отражают совпадения текста. Общие настройки, порядок других
правил и реальные ответы сети могут менять результат.

| Поставка | Группа профилей | Профилей | Различных блоков Discord/STUN |
|---|---|---:|---:|
| 1.9.6 | general, ALT и ALT2–11, четыре FAKE TLS AUTO, три SIMPLE FAKE | 19 | 1 |
| 2.0.0 | general, ALT2–4, ALT6–11, FAKE TLS AUTO ALT/ALT2/ALT3, три SIMPLE FAKE | 16 | 1 |
| 2.0.0 | ALT и FAKE TLS AUTO | 2 | 1 |
| 2.0.0 | ALT5, ALT12, ALT13, ALT14, EXP и FAKE TLS AUTO ALT4 | 6 | 6 |

В 1.9.6 все 19 блоков TCP различаются. Для UDP в целом есть восемь
сочетаний, но различия касаются других правил. В 2.0.0 уже **восемь**
вариантов именно для начального обмена Discord/STUN. Правило TCP для
`discord.media` выделено в 18 из 19 и 23 из 24 профилей соответственно.
Исключение в обеих сериях — ALT5. Сравнить [старый ALT11](https://github.com/Flowseal/zapret-discord-youtube/blob/1.9.6/general%20%28ALT11%29.bat)
с [новым ALT11](https://github.com/Flowseal/zapret-discord-youtube/blob/2.0.0/general%20%28ALT11%29.bat)
и [EXP](https://github.com/Flowseal/zapret-discord-youtube/blob/2.0.0/general%20%28EXP%29.bat).

В 2.0.0 одиночное действие и сочетания нескольких действий встречаются
в разных блоках. В EXP действия распределены по этапам обмена. Общие
модули Lua вынесены из профилей. Для YouTube в [служебном меню](https://github.com/Flowseal/zapret-discord-youtube/blob/2.0.0/service.bat#L880-L948)
есть отдельный выбор поведения, поэтому даже полный разбор файлов general
не восстанавливает состояние службы в прошлом. В обеих сериях штатные
тесты профилей не проверяют речь и воспроизведение стрима в Discord.

**Вывод для подбора.** Считать вариантом сочетание протокола, стадии и
действия. Название BAT-файла для этого непригодно. Старый ALT11 мог
оказаться лучшим для картинок и иметь ровно тот же голосовой блок, что
и остальные 18 вариантов.

### Матрица возможностей

Статус относится к **работающему коду Windows**. «Частично» означает,
что реализация ограничена режимом или стадией. «Нет» означает, что
сопоставимого механизма в пути трафика приложения не найдено.

| Область | zapret и zapret2 | Slipstream Windows | Что делать |
|---|---|---|---|
| Охват приложений | [winws](https://github.com/bol-van/zapret/blob/v72.9/nfq/nfqws.c#L596-L658) обрабатывает сетевые пакеты через WinDivert. | **Частично.** [Системный режим](../crates/slipstream-windows-adapter/src/bin/system/routes.rs) выбирает публичный IPv4 через Wintun. [Режим Discord](../crates/slipstream-windows-adapter/src/bin/system/runtime/wintun_media.rs) ограничен отдельными адресами. WinDivert используется точечно. | Закрыть пробел между сокетом приложения и адаптером. |
| Владение соединением | [Новые фильтры](https://github.com/bol-van/zapret2/blob/v1.0.9/docs/manual.md#L1017-L1046) связывают приложение и сетевой обмен через таблицы ОС. | **Частично.** Есть [подпись клиента](../crates/slipstream-windows-adapter/src/bin/preview/browser/discord.rs), [дерево процессов и TCP](../crates/slipstream-windows-adapter/src/bin/preview/owner.rs), [срок жизни пары](../crates/slipstream-windows-adapter/src/bin/system/media_engine/owner.rs). У реального UDP нет такой привязки. | Учесть дочерний процесс, повторное использование PID и порта. |
| Прокси | Отдельный `tpws` в v1 поддерживает прозрачный TCP и SOCKS4/5 CONNECT. Это другая программа со своими ограничениями платформы. | **Частично.** Браузер и запускаемый Discord получают локальное правило, [прокси](../crates/slipstream-windows-adapter/src/bin/preview/relay.rs) принимает проверенный CONNECT к порту 443. Общедоступного SOCKS-сервера нет. | Оставить доступ ограниченным приложением. TCP-прокси не доставит голосовой UDP. |
| Выбор правил | [v1](https://github.com/bol-van/zapret/blob/v72.9/nfq/desync.c#L228-L304) выбирает первый подходящий профиль. [v2](https://github.com/bol-van/zapret2/blob/v1.0.9/docs/manual.md#L858-L965) добавляет шаблоны, наборы фильтров и действия Lua. | **Частично.** [Общая политика](../crates/slipstream-core/src/routing_policy.rs) и наборы стратегий есть. Допустимые способы различаются по адаптерам. | Разделить доступность механизма, допуск конкретного потока и выбор действия. |
| Состояние потока | [Учёт потоков](https://github.com/bol-van/zapret/blob/v72.9/nfq/conntrack.c) в обоих направлениях, сборка начала диалога, уточнение протокола по мере поступления данных. | **Частично.** [Стек](../crates/slipstream-windows-adapter/src/bin/system/stack.rs) и [очереди UDP](../crates/slipstream-windows-adapter/src/bin/system/datagrams.rs) ведут соединения внутри туннеля. Для голоса вне него нет привязки к попытке. | Один ограниченный сроком контекст на попытку. Разделить голос и видео. |
| Голосовой канал управления | Готовые профили обычно отделяют TCP для `discord.media`. | **Есть в частной сборке.** [Правило запуска](../crates/slipstream-windows-adapter/src/bin/preview/browser.rs) и [проверка в прокси](../crates/slipstream-windows-adapter/src/bin/preview/relay.rs). В [206](#x64-voice-206) пять отдельных проверок получили Hello. В [207](#x64-voice-207) и [209](#x64-voice-209) сам клиент дошёл до Ready. | Оставить как контроль при изменении UDP. |
| Начало звонка | Отдельные признаки [Discord и STUN в v1](https://github.com/bol-van/zapret/blob/v72.9/nfq/protocol.c#L1011-L1029) и [v2](https://github.com/bol-van/zapret2/blob/v1.0.9/nfq2/desync.c#L1738-L1748). В профилях предусмотрена отдельная обработка до начала медиапотока. | **Частично.** [Запрос и ответ Discord](../crates/slipstream-windows-adapter/src/bin/system/datagrams.rs) распознаются внутри Wintun. Общего обработчика STUN и выбора стратегии на реальном пути звонка нет. | Сначала доказать охват и отличить форматы. Затем испытывать действия раздельно. |
| Действия над UDP | Есть дополнительные пакеты, изменение длины и другие раздельные действия для отдельных протоколов. | **Частично.** [Проверка 225](#x64-voice-225) добавляет служебные пакеты только перед первым запросом проверенной пары Discord. В обычном режиме остаётся [правило Windows](DECISIONS.md#windows-preview-udp-discovery). | Три входа прошли. Проверить речь и стрим отдельно. Для общего подбора нужны сравнимые серии. |
| HTTP и TCP/TLS | [tpws](https://github.com/bol-van/zapret/blob/v72.9/tpws/tamper.c) работает с потоком TCP. [Пакетный движок](https://github.com/bol-van/zapret/blob/v72.9/nfq/desync.h) также управляет разбиением, порядком, параметрами пакетов и первым обменом. | **Частично.** [Записи TLS](../crates/slipstream-windows-adapter/src/bin/preview/records.rs), [отдельный первый обмен x64](../crates/slipstream-windows-adapter/src/bin/system/media_engine/flight.rs) и [отбор по результату](../crates/slipstream-windows-adapter/src/bin/system/media_engine.rs) уже есть. Для обычного HTTP отдельной адаптации в [системном пути](../crates/slipstream-windows-adapter/src/bin/system/runtime.rs) нет. | Сохранить работающий TLS. Добавлять только проверяемые семейства действий с отдельной оценкой результата. |
| QUIC и HTTP/3 | Понимают начало QUIC, собирают части рукопожатия и используют доступное имя. | **Нет аналога в системном пути Windows.** Обычная передача UDP не доказывает классификацию QUIC. | Отдельно проверять загрузку и продолжение видео в браузере. Оставить UDP/443 доступным. |
| Другие протоколы | [Семь классов v1](https://github.com/bol-van/zapret/blob/v72.9/nfq/protocol.h#L10-L20) включают также WireGuard и DHT. [v2](https://github.com/bol-van/zapret2/blob/v1.0.9/nfq2/protocol.h#L8-L27) добавляет DTLS, XMPP, DNS, MTProto, BitTorrent и µTP. | **Нет общего аналога.** Разрешение имён в приложении и распознавание чужого DNS-трафика решают разные задачи. | DTLS рассмотреть при подтверждении в звонке. Другие протоколы отложить до конкретного случая. |
| Списки и исключения | Домен, IP, подсеть, порт, версия IP, сеть, [автосписки по сбоям](https://github.com/bol-van/zapret2/blob/v1.0.9/docs/manual.md#L927-L1015). | **Другой подход.** Встроенные группы и исключения, локальные наблюдения для конкретного узла. Есть отдельный [путь Geph](../crates/slipstream-windows-adapter/src/bin/preview/geph.rs) для разрешённых групп. | Не импортировать списки Flowseal. Отделить выбор стратегии от права менять маршрут. Discord и YouTube остаются локальными. |
| Автоподбор | В v1 автосписок решает, нужно ли применить правило. В v2 есть [счётчики и смена стратегий](https://github.com/bol-van/zapret2/blob/v1.0.9/lua/zapret-auto.lua). В ZIP Flowseal 2.0.0 этой библиотеки нет. | **Частично.** [Обучение TLS](../crates/slipstream-windows-adapter/src/bin/preview/adaptive.rs) хранит до 256 записей в памяти на 300 с. [Медиарежим](../crates/slipstream-windows-adapter/src/bin/system/media_engine/continuity.rs) ограничивает срок подтверждения конкретного адреса. TLS голосового WebSocket участвует в общем подборе. Для голосового UDP подбора нет. | Учить отдельно по сети, протоколу и стадии. Успех картинки не повышает рейтинг голосовой стратегии. |
| Расширение движка | v1 содержит встроенные действия. v2 разделяет [ядро и Lua](https://github.com/bol-van/zapret2/blob/v1.0.9/docs/manual.md#L305-L339), поддерживает таймеры, сценарии и оркестрацию. | **Нет произвольных сценариев.** Варианты заданы кодом Rust. | Оставить типизированные операции. Проверять совместимость набора при сборке, исключить произвольные сценарии с повышенными правами. |
| Проверка доступности | [blockcheck](https://github.com/bol-van/zapret/blob/v72.9/blockcheck.sh), [blockcheck2](https://github.com/bol-van/zapret2/blob/v1.0.9/blockcheck2.sh) и [тесты Flowseal](https://github.com/Flowseal/zapret-discord-youtube/blob/2.0.0/utils/test%20zapret.ps1) проверяют разные уровни, включая веб-запросы, доступность и передачу тела ответа. | **Частично.** Контрольная сумма полного файла, галерея, анимация, [события RTC](../scripts/windows-preview/select_discord_voice.ps1), тесты UDP на локальном стенде. | Добавить раздельные результаты для обнаружения адреса, двустороннего звука и движущегося видео. |
| Служба и обслуживание | [Оболочка Flowseal](https://github.com/Flowseal/zapret-discord-youtube/blob/2.0.0/service.bat) включает выбор стратегии, автозапуск, диагностику конфликтов, проверку версии, обновление списков, настройки игр и YouTube. | **Частично.** Временное владение драйвером, проверка конфликтов и выход вместе с парой процессов. Служебные [контракты WFP](../crates/slipstream-windows-adapter/src/wfp_runtime/mod.rs) сами трафик не обрабатывают. | Единый запуск, понятное состояние и проверенный выход. Не завершать чужие службы, не править hosts и не чистить данные Discord. |
| Имя, кэш и сеть | В [zapret2](https://github.com/bol-van/zapret2/blob/v1.0.9/docs/manual.md#L990-L1144) есть кэш сведений об адресах, условия по сети и серверный режим. В обоих семействах есть `mdig` для массового разрешения имён и `ip2net` для объединения адресов в префиксы. | **Частично.** В Slipstream есть история адресов узла, проверка исходного интерфейса и ограниченные по времени результаты проверок. Массовое построение подсетей и серверный режим в клиенте не нужны. | Привязывать наблюдения к сети. Общий IP нескольких сервисов не даёт права менять трафик всех этих сервисов. |
| IPv6 и остальные платформы | Исходники включают IPv4/IPv6, Linux, BSD, интеграцию с роутерами, [утилиты адресов и DNS](https://github.com/bol-van/zapret2/blob/v1.0.9/docs/manual.md#L4952-L5035). [tpws](https://github.com/bol-van/zapret/blob/v72.9/Makefile) имеет другую область применения. | **Частично.** Системный путь Windows рассчитан на IPv4, частное расширение — на x64. На [macOS](../spike/tproxy.py) есть отдельные механизмы для голоса и ограниченного QUIC. | Вынести общие решения и тесты. Поддержку IPv6, ARM64 и других ОС подтверждать отдельно. |

### Где останавливается реальный звонок

~~~text
Клиент Discord → HTTPS, голосовой WebSocket → Hello → Ready
                                                       ↓
                      клиент получает отдельный адрес UDP
                                                       ↓
             ┌──────────────────────────────────────────┘
             ├─ Только медиа (217, 219) → Wi-Fi
             │  Два сокета, в окне 217 ответов нет до тайм-аута.
             │  В 219 распознаны 12 запросов Discovery.
             │
             └─ Системный режим (220) → Wintun → UDP-сокеты
                24 отправки, 4 смены порта, 0 совпавших ответов.
                Вход на Wi-Fi одновременно с этим не измеряли.
~~~

[Discord описывает](https://docs.discord.com/developers/topics/voice-connections)
голосовой WebSocket и двусторонний UDP отдельно. В [207](#x64-voice-207)
адрес UDP оказался вне набора маршрутов. В [209](#x64-voice-209) зафиксированы
21 попытка и 21 тайм-аут. В окне 17:34:33–17:35:08 наблюдались две пары
сокетов. Путь к `Discord.exe` совпал с основным процессом, PID отличался.
Родство процессов эта выборка не проверяла. По одной таблице портов
нельзя определить получателя и подтвердить, что это был именно STUN.
Содержимое звонка не записывали. Место потери ответа и причина успеха
звонка с zapret остаются неизвестными.

Сравнение функции `IsDiscordIpDiscoveryRequest` в v72.9, v72.13,
[v1.0.7](https://github.com/bol-van/zapret2/blob/v1.0.7/nfq2/protocol.c#L1451-L1466)
и [v1.0.9](https://github.com/bol-van/zapret2/blob/v1.0.9/nfq2/protocol.c#L1467-L1482) дало одинаковый текст.
Распознавание одного формата не решает задачу охвата и доставки.
[WinDivert](https://reqrypt.org/windivert-doc.html) предоставляет сведения
о процессе и содержимое сетевого пакета на разных уровнях.
[Таблица UDP Windows](https://learn.microsoft.com/en-us/windows/win32/api/udpmib/ns-udpmib-mib_udprow_owner_module)
содержит локальную привязку. Для решения нужны согласованные наблюдения
о владельце и потоке.

<a id="x64-share-dec16"></a>
## Windows · Discord screen share, December 16

On the physical PC, Discord logged a screen source at 22:07:11 local
time. The stream entered `RTC_CONNECTED` at 22:07:12 and left it at
22:07:32. The user had no viewer to check playback. These events fall
after the measured 229 run and before the 230 start at 22:14:30.
Neither trial gets credit for this connection.

The filtered renderer events show no confirmed count of transmitted
frames. The local receipts are `screen230meta.log`, `screen230rtc.log`
and `screen230frames.log` in `engine-native/continuity`. The filenames
identify when the logs were reviewed. To verify playback, match an
active Slipstream run to a second participant seeing a moving timer
for at least a minute. Check two-way audio separately.

<a id="x64-gateway-230"></a>
## Windows · Gateway before the first voice attempt, December 16

[229](#x64-voice-229) completed the update check but closed four times
before READY. The private voice launcher used the ordinary relay for
Gateway. Two tested desktop response rules were missing from this path.
Reproduced both with local sockets, synthetic client traffic and no
account. Kept the same uplink and adaptive framing. See the [decision](DECISIONS.md)
and [regression tests](../crates/slipstream-windows-adapter/src/bin/preview/relay/tests.rs).

| Case | Before | Private voice path in 230 |
|---|---|---|
| 10,447 complete bytes, 20,415 delivered, remaining 6,421 bytes after 3.5 s | Stopped after 20,415 bytes at the 3 s gap | All 26,836 bytes intact. The ordinary control still stops at 20,415. |
| No tail arrives | Timeout | Still bounded at 5 s in this case. One partial-record deadline. |
| Empty or truncated upstream EOF, client keeps writing | Upstream half remained open past the 2 s test bound | Flushed bytes arrived and the connection ended. A complete record still permitted a final upload. |

**Physical Windows x64, system build from `3121c5d00`.** All 14 files
matched. Compared with 229 only the system binary, its launcher pin
and checksums changed. The 229
client was reused byte for byte. System owner start 22:14:30.292, client
launcher 22:14:30.864. The updater advanced at 22:14:32. Gateway logged
CONNECTED and READY in that order at 22:14:37. The user confirmed the
channel list. No earlier CLOSED. This is one successful launch. Past
launches also sometimes succeeded quickly, including 228. The delayed
record and half-close tests cannot establish the cause of the earlier
1006 events.

From READY to 22:19:29 inclusive, no reconnect or close was recorded.
The sole CLOSED occurred at 22:19:30, the same second as the scheduled
owner exit. No native voice attempts were logged in this run.
Across 37 checks from 22:14:33 through 22:19:27, no winws or error
marker was observed. The first Gateway open marker appeared by 22:14:44.
A fresh check found no trial interface, trial address or active driver
conflict. Settings matched. Discord and its separate client proxy were
still open at this check. See `tail230.log`, `gateway230trial.log`,
`summary230trial.json`, `live230.log`, `end230.log` and `idle230.log`.

The private console reports Gateway opens and terminal outcomes
separately from voice counters. Best-effort markers are cumulative
within one owner. They provide no address, client identity or traffic
contents. Neither normal READY nor missing markers prove that the new
timeout allowance was needed in a particular connection.

**Independent UDP control on the same PC.** During this trial a local
echo fixture ran for 75 seconds. It delivered 3,751 simulated video
frames and 751 synthetic voice packets in each direction across
60,020 ms of silence. The largest frame gap was 20 ms, drops zero.
This uses loopback sockets. It cannot verify a microphone, a remote
speaker or playback in Discord. See `voice230test-silence.log`.

Local receipts in `engine-native/continuity` include `red230.log`,
`green230.log`, `native230.log`, `gateway230test.log` (9 physical x64
tests), `voice230test.log` (18 physical x64 tests), `lint230-*.log`,
`release230.log`, `preflight230.log`, `evidence230.log`, `gateway230.log`
and `monitor230.log`. Six ordinary browser controls in `browser230.log`
and eleven packaging tests passed.
The system SHA-256 is
`4e31e8bc50af6a1ca0d6c8c99fd52893a96a10e29ccdddd8b75b8075a25eab88`.
The client SHA-256 is
`d0822acb9990784cf984b2c24e76deda94e448cf456da256a6c3ad6393caba03`.
The private ZIP SHA-256 is
`e750c6e06dcdedd5dbd208bb8358e66418d917458b0f04340065ab5c15c8495c`.

<a id="x64-voice-229"></a>
## Windows · Rapid Discord rejoins, December 16

**229.** Replayed the 15 native attempt offsets from [228](#x64-voice-228)
in the [loopback test](../crates/slipstream-windows-adapter/src/bin/system/stack/tests.rs).
Before the fix, attempt 11 at +19.546 s left 20 sockets admitted instead
of 22. Attempts 8 through 11 span 4.762 s. A rigid rolling limit skipped
the last pair despite idle capacity earlier. Native timestamps approximate
when the adapter saw each pair. The reproduction identifies a sufficient
cause, without assigning a particular Windows packet to the marker.

[Admission](../crates/slipstream-windows-adapter/src/bin/system/media_engine/voice_start.rs)
now refills continuously with the same sustained allowance and a burst of
three checks. The simulated client received the expected replies on all
30 sockets. The older 23-attempt test also passed. Both tests use synthetic
ownership and a local echo peer. The five-minute pressure test bounds the
number of checks at 183 including both endpoints. No change to the client
launcher, Gateway selection, destination, packets per socket or lifetime.

Local receipts in `engine-native/continuity` include `red229.log`,
`unit229.log` (30 passed, one ignored), `voice229test.log` (33 passed on
physical x64), `lint229-*.log`, `release229.log` and `preflight229.log`.
Eleven packaging tests passed. The system SHA-256 is
`2609583e59131a643c5d9f66a6dc465a3aa842d3ef4c7b014d1d059aec578a76`.
The private ZIP SHA-256 is
`89dfb6e9e8b6456c20491273cbaf39088328fd744cbc82b9b13b073e79eebe58`.
All 14 staged files matched.

**Physical x64, fresh Explorer launch of 229.** Both running components
matched the verified kit. The system owner started at 21:55:48.476,
the launcher at 21:55:49.033. The first update check passed at 21:55:50.

| PC time | Result |
|---|---|
| 21:55:54–21:57:29 | Four Gateway connections closed with code 1006 before READY, after approximately 28, 5, 5 and 46 seconds. No voice attempts yet. |
| 21:57:42 | Gateway CONNECTED and READY in the same second. |
| 21:57:52–21:58:30 | 19 native attempts, 19 resolved, 19 echoes, 19 successes, 18 changes of endpoint, no timeouts or failed sockets. User confirmed every join. |
| 21:58:07.777–21:58:11.705 | Four consecutive successes within 3.928 seconds. The preparation marker was present by 21:58:04. No limit marker observed through 22:00:41. |
| 22:00:48–50 | Gateway CLOSED at the five-minute deadline. Owner exit observed. Independent idle check passed. Settings matched. Discord and its client proxy remained open at that snapshot. |

The kit used no Geph. No winws process was observed. Socket success
does not establish audio in either direction, recovery after silence or
a moving stream. The pre-READY failures precede the voice checks.
Code 1006 alone cannot identify the cause. On recurrence, correlate the
Gateway close with the system relay's Gateway partial-record deadlines
and upstream read error counters. Separate these from a scheduled stop.

See `evidence229.log`, `gateway229.log`, `firstfour229.log`,
`progress229.log`, `summary229trial.json`, `precise229trial.txt`,
`epochs229trial.txt`, `live229.log`, `end229.log` and `idle229.log`
in the same local receipt directory. The voice cutoff was 22:00:47.

<a id="x64-voice-228"></a>
## Windows · Repeated Discord joins in the same process, December 16

**228, physical Windows x64, `34703c750`.** The fixed three-check budget
in [227](#x64-voice-227) affected only startup preparation. Its fourth
attempt stopped at six prepared sockets instead of eight in the fixture.
With three checks per rolling five seconds the client received all 46
replies for the 23 rounded offsets. Retain every admitted binding until
the trial exits, even across a refill or a nonconsecutive repeat. Reject
a pair sharing even one old binding. The passive observer is unchanged.

All 14 staged files matched. Owner start 21:49:53.598, native updater
current 21:49:55, Gateway READY 21:49:58. No winws. The kit had Geph
disabled. A separate Geph process predated the trial and was left alone.

| PC time | Observed on the physical PC |
|---|---|
| 21:50:10–28 | Ten socket successes, one echo each. By 21:50:19 the advisory markers confirmed four checks and four preparations. |
| 21:50:30.322 | Attempt 11 sent three echoes. No socket result before the next endpoint. The limited-socket marker was present by 21:50:38. |
| 21:50:36–43 | The next four attempts succeeded. The user also reported one delayed join followed by recovery. |
| 21:54:53–55 | Gateway closed at the trial deadline. Owner exit observed. A fresh idle check found no trial link or address. Settings matched. Discord and the client proxy were still open at that check. |

Across the measurement through 21:54:52 there were 15 native attempts,
14 endpoint changes, 14 successes and zero reported timeouts. Neither
the cumulative marker nor the native log identifies an exact association
between a skipped socket and an attempt. Audio and stream quality require
separate confirmation.

Local receipts in `engine-native/continuity` include `red228.log`,
`unit228.log` (28 passed, one ignored), `voice228test.log` (31 passed on
physical x64), `preflight228.log`, `evidence228.log`, `firstfour228.log`,
`firstlimit228.log`, `helperstate228.log`, `summary228trial.json`,
`precise228trial.txt`, `epochs228trial.txt`, `live228.log`, `end228.log`
and `idle228.log`. The system SHA-256 is
`4b692995b163f5941cf6e966a8abf8df5f88e228b041c5ed10aa623be36a1b83`.
The private ZIP SHA-256 is
`78724b0a30082acd8d84c30f4a317f31d2827acd587b81574fbc8a11ee120414`.

<a id="x64-voice-227"></a>
## Windows · First join after the updater, December 16

**227.** Two local failures reproduced independently of the network.
These are possible explanations for [226](#x64-voice-226), whose counters
cannot identify which pair was skipped. In 225 a lone request expired
one minute after a successful join. The same total in 226 does not
establish that a verification timed out.

| Fixture | Old result | New result |
|---|---|---|
| A single pending request at 0 ms and a new pair together at 125 ms | The old request took a member of the fresh pair. Zero sockets prepared. | Expire before matching. Three original requests arrived intact. Only the two fresh sockets received preparation. |
| One login bind at +5.2 s, two new binds at +9.7 s in the same child | The older bind still counted as a third candidate. | The private active check can exclude one distinct login bind. The passive observer still rejects all three. |

The examples use synthetic timings. A snapshot of 226 after the retry
does not reconstruct the first set of binds. Preserve the full-set
stability check and [guard conditions](DECISIONS.md). Use a fresh pump
timestamp after adapter backpressure. Delay the launcher signal until the
first route and owner checks pass. The console records each of three pair
decisions separately from expired singles. It never prints socket details.

Local receipts in `engine-native/continuity` include `red227.log`,
`unit227.log` (25 tests), `voice227test.log` (27 on physical Windows x64),
`lint227.log` and `preflight227.log`. Eleven packaging tests passed.
The system SHA-256 is `8b5682b3f80c4eec0c1c6b119dee3258f01cd88bb8679e81aeaa5126f5a715a7`.
The private ZIP SHA-256 is `4a62c399c72377e67b072dbcecce848e3ce15ed41bb0220be77fa038d25c118d`.
All 14 staged files matched. Preflight found no active trial interface.

**Physical x64, fresh Explorer launch of 227 (`33320debc`).** Both
running executables came from the verified 14-file kit. The system owner
started at 21:38:41.732 and the client launcher at 21:38:42.177. The
first manifest check returned up to date at 21:38:43. Gateway reached
READY at 21:38:46. No winws. The voice trial uses no Geph. A separate
Geph process had no established remote TCP connection at the sample.

| PC time | Discord native events |
|---|---|
| 21:38:52–53, 21:39:04, 21:39:05–06 | Three consecutive socket successes, one echo each, three distinct endpoints. |
| 21:39:08–14, 21:39:17–23 | Two timeouts on the fourth endpoint, three echoes each. |
| 21:39:26 | A fifth endpoint, with no terminal event before switching again. |
| 21:39:30–21:40:40 | Five completed timeouts on the sixth endpoint and one attempt still pending at the cutoff. |

These are connection attempts including automatic retries. They cannot
establish how many times the user joined or whether anyone heard audio.
The system trial was still active and Gateway had no recorded close in
this interval. First-join socket success is confirmed. Reliable repeated
connections, audio and streams remain open.

[Gate::note](../crates/slipstream-windows-adapter/src/bin/system/media_engine/voice_start.rs)
counts candidate pairs **before** attribution. In 227, after three checks
the relay forwarded new mappings without startup preparation. The gate
persists across endpoint changes until this trial exits. The first
failure also coincided with a new endpoint. The native log cannot
identify the gate decisions. Correlate the three decisions and the
first subsequent skipped pair before attributing the timeout to the cap.
Local evidence includes `owner227.log`, `evidence227.log`,
`events227initial.txt`, `epochs227initial.txt` (anonymous endpoint
ordinals) and `summary227initial.json`. The latter three refer to the
fixed window 21:38:41–21:40:40.

The full measurement through 21:43:40 (last complete second before
the deadline) recorded 23 connection attempts, 3 socket successes and
18 timeouts. One attempt had no terminal event before switching
endpoints, and the final one started at the cutoff. The gateway CLOSED
event and the end of the system owner were both observed at 21:43:42,
well after the first voice timeout. Settings matched. A fresh idle check
found no trial interface or address. Discord and the client proxy were
still open. See `summary227trial.json`, `events227trial.txt`,
`epochs227trial.txt`, `live227.log`, `end227.log` and `idle227.log`.

<a id="x64-voice-226"></a>
## Windows · Starting the updater and the call separately, December 16

**226.** With only the 225 client shortcut running on physical Windows
x64, five update checks failed between 21:01:30 and 21:03:35. The client
launcher handles media and voice control. It does not activate the system
route for the native updater. After the system trial started at 21:03:18,
the next fresh check at 21:03:40 returned `up to date` in the same client.

[One local launcher](TROUBLESHOOTING.md#discord-shows-chats-and-images-but-stays-on-connecting)
now waits for the system component. All 14 staged files matched. System
SHA-256 `81f96898ce7ffb1786812da74e0df6839566b3f15631a36def3e41a4c68505b7`.
Nine physical x64 focused tests, seven launcher fixtures and 11 packaging
tests passed. The system owner started at 21:09:34.291, the client launcher
at 21:09:34.827. First manifest check at 21:09:35 returned `up to date`.
Gateway reached READY at 21:09:38. This did not test a client replacement.

| PC time | Discord events |
|---|---|
| 21:09:44–50 | Three echo attempts, timeout, SOCKET_FAILED |
| 21:09:52 | Same endpoint, first echo, SOCKET_SUCCEEDED |

The user confirmed the second join. The two screenshots show one
cumulative state. Two pairs checked, two sockets prepared, twelve
preparation sends, no send error, one expiration. Nine Discovery
requests sent, two replies matched and queued, zero rebinds. Only
one pair received preparation. Neither the order nor the reason for
the missed pair can be read from these totals. A lone request can
expire too. No audio or stream acceptance. No winws. The trial used
no Geph. After expiry the separate idle snapshot found no trial
adapter/address or driver conflict, and settings matched. The client
proxy and Discord were still running.

Local evidence under `engine-native/continuity` includes `system226.log`,
`evidence226.log`, `events226.txt`, `summary226.json`, `scope226.log`,
`fixture226.log`, `voice226test.log` and `idle226.log`.

<a id="x64-voice-225"></a>
## Windows · Trial of the Discord startup profile, December 16

**225.** The [Flowseal 1.9.6 voice block](https://github.com/Flowseal/zapret-discord-youtube/blob/1.9.6/general%20%28ALT11%29.bat)
uses a separate action on setup packets. The [v72.9 defaults](https://github.com/bol-van/zapret/blob/v72.9/nfq/params.c#L272-L281)
specify a zero-filled 64-byte payload. The last observed peer from 223
fell within the profile's UDP port ranges. This does not identify the
profile formerly active on the PC. Slipstream implements the sequence
using its own connected UDP sockets only for approved initial Discord
Discovery pairs. It does not import profiles or act on generic STUN.
See the [trial scope](DECISIONS.md) and
[implementation](../crates/slipstream-windows-adapter/src/bin/system/media_engine/voice_start.rs).

Portable and physical x64 focused suites each passed 27 tests
(`discovery225.log`, `voice225test.log`). Loopback checked both sockets,
unchanged application bytes, no repeated prelude, expired, missing or
changed ownership and the scheduler wrap. Both feature sets passed x64
Clippy. The ordinary parser rejects the new switch. The x64 private
release built.

**Physical Windows x64, same channel.** The system executable from
`83cba7ceb` had SHA-256
`c59e2755839074eb520a9617465e1dad45a0aaff4b00eab586532270138f540e`.
The first launcher arrived five seconds after the 90-second deadline.
The relay had already removed its adapter. That run does not count
as a voice attempt. A one-use launch handshake then waited for the
desktop user and the relay's actual ready prompt before opening the
client. Discord attached. Two Gateway connections closed before READY
on the third connection. Voice startup and Gateway login are separate.

| Local time | New admitted sockets | Preparation sends | Discovery sent / matched / queued | Native client |
|---|---:|---:|---:|---|
| 20:52:28 | 2 | 12 | 2 / 2 / 2 | SOCKET_SUCCEEDED |
| 20:53:56 | 2 | 12 | 2 / 2 / 2 | SOCKET_SUCCEEDED |
| 20:54:15 | 2 | 12 | 2 / 2 / 2 | SOCKET_SUCCEEDED |

The user confirmed all three joins, including both rejoins without a
restart or region change. No winws, Geph route, socket replacement,
preparation error or native setup timeout. Audio was unavailable to
test. No stream verdict. These are three joins within one session,
not a randomized comparison with the previous build.

Whole-trial totals were **9 sent, 6 matched, 6 queued**. Three isolated
increments near the one-minute marks (20:53:29, 20:55:19, 20:56:19)
had no new pair or native connection attempt and no matched response.
The counters do not identify their purpose. Do not infer successful
audio or a keepalive failure from them. The 300-second owner ended
at 20:56:24 with exit 0. Adapter removal, original IPv4 routes, settings
comparison and an independent idle snapshot passed. At that point
the client proxy was still running. After the user's tray exit a second
snapshot confirmed zero Discord, preview, system and winws processes.
The one-use control folder was removed.

Local receipts in the private media build's `engine-native/continuity`
directory are `trial225.log`, `trial225b.log`, `events225.txt`,
`gw225.log`, `verify_local225.log` and `verify_after_quit225.log`. The standalone kit retains the same
two executable hashes and replaces the temporary SSH coordination
with two local launchers. The staged kit passed 16 file checks and
read-only preflight. [226](#x64-voice-226) supersedes this launch sequence.

<a id="x64-voice-224"></a>
## Windows · Why a silent socket can keep its port, December 16

**224.** [223](#x64-voice-223) had no rebinds. Its totals alone cannot
explain why. A loopback test uses nine new socket pairs and sends at
0, 1 and 3 seconds on each socket. Only the timing and counts come from
the trial. All request fields are synthetic. With identical requests,
all 18 silent sockets changed ports once. Changing the opaque port field
on the first retry kept all 18 original mappings. Both cases delivered
all 54 datagrams unchanged to the local receiver.

[Aggregate skip counters](TROUBLESHOOTING.md#discord-shows-chats-and-images-but-stays-on-connecting)
distinguish changed requests, mixed traffic and local socket failures.
The eligibility rules are unchanged. `discovery224.log` and
`voice224test.log` each passed 16 focused tests, including open failure
and a reply arriving during socket creation. The Windows test ran on
the physical x64 PC over loopback. Its temporary executable was removed.
The x64 system binary built and both configurations passed Clippy.
These counters were absent in 223. No further live call was made.

<a id="x64-voice-223"></a>
## Windows · Discord Discovery on Wintun and Wi-Fi, December 16

**223.** The three 90-second trials of [222](#x64-voice-222) missed the
overlap between a fresh voice attempt and the adapter counters. The first
six requests came after the monitor expired. All three teardowns passed.
For the next check the user kept the same desktop launcher from
`519b2b433`. Its binary matched the one in `81955db31`. Both kits matched
all 17 files. Private 223 archive SHA-256
`33e6f6c1a44df231cabceac6c2d406dd2e8308133d22bc9e4949a087cf48ff3f`.

On the physical x64 PC, `--trial-system-voice` ran from 20:21:57 to
20:26:57 local time with 116 IPv4 prefixes, no Geph or winws. Gateway
READY followed a client reload at 20:24:38. The user joined the same
channel and stayed on Connecting. The filtered native log
(`result223/events-final.txt`) shows nine attempts, 27 sending-echo
events, nine UDP timeouts and nine socket failures. `trial223.log`
shows 54 Discovery requests and 54 sends, zero replies, queued replies,
unmatched packets, rebinds or restored mappings. The 29 receives across
all UDP traffic are outside this Discovery verdict.

Windows Packet Monitor counted UDP for the selected voice server address
and port on both adapters. Each sample started before the two fresh
sockets of one Discord child appeared. The destination stayed stable
within each sample. Event totals matched adapter counters. Exclude the
partial attempt at the start of each trace. Each row counts the same
attempt at two observation points. No packet contents were collected.

| Local evidence | Fresh pair | End | Client timeout (whole second) | Wintun out / in | Wi-Fi out / in |
|---|---|---|---|---|---|
| `live223.log` | 20:24:58 | 20:25:04.971 | 20:25:04 | 6 / 0 | 6 / 0 |
| `live223-next.log` | 20:25:39 | 20:25:45.973 | 20:25:46 | 6 / 0 | 6 / 0 |
| `live223-end.log` | 20:26:29 | 20:26:37.373 | 20:26:35 | 6 / 0 | 6 / 0 |

All three windows cover the three sends per socket. Only the last one
unambiguously extends past the logged timeout. No matching inbound
datagram was visible at Wi-Fi during these intervals. The observations
cannot establish radio delivery, receipt by the server or the point of
loss. No port changed in this run. [220](#x64-voice-220) changed four
ports without recovering the call. Neither result qualifies voice or
streaming. Avoid repeating a call just to test late reply delivery.

The temporary traces and filters were removed. The adapter closed,
original IPv4 routes verified and the settings digest matched. At
20:28:52 Discord and the preview processes had exited. The monitor was
idle with no filters and `--check-discord-idle` passed.

<a id="x64-voice-222"></a>
## Windows · Late reply after a client retry, December 16

**222.** The two queue checks in 220 cover arrivals during socket creation.
They cannot cover a reply to the first port after the retry has reached
the peer. `red222-late.log` reproduced loss in that interval on loopback.
The relay now keeps the old connected socket for a short [grace
period](DECISIONS.md). `restored` counts valid delayed responses that
selected the original mapping. `unmatched` also includes rejected late
datagrams on that socket. They cannot select a mapping.

`unit222.log` passed 234 portable tests. `voice222test.log` passed 37 on
the physical PC. The peer sent the reply only to the first port after
receiving the retry from the second. The client received it once and
continued on the original port. An ID mismatch and an arrival at the
deadline both left the second mapping intact. Both x64 configurations
passed Clippy. These tests do not establish that the real server replied.

<a id="x64-voice-221"></a>
## Windows · Distinguish an unmatched datagram from silence, December 16

**221.** The counters in [220](#x64-voice-220) could not distinguish a
missing datagram from one the relay received but could not match. Count
complete inbound datagrams on a socket with an outstanding Discovery
request as `unmatched` if the parser rejects them. They still reach the
normal delivery path. An expired request, a different socket with no
pending request and a duplicate after a match do not count. No endpoint,
identifier or payload is logged.

`red221.log` reproduced a separate false positive with zero identifiers
on both sides. Reject this reply in the shared parser. The observed
requests in 219 had nonzero IDs, so this does not explain that failure.
Loopback also covered two sockets with the same SSRC and different
nonzero port fields. Only the silent socket changed ports, and each
answer reached the correct client once. `unit221.log` passed 232 tests,
`voice221test.log` passed 33 on physical x64. Both runs had one ignored
test. Both x64 feature configurations passed Clippy with warnings denied.
The test executable was removed. This change has no live call verdict.

<a id="x64-voice-220"></a>
## Windows · Wintun retry identity, December 16

**220.** Using the request shape seen in 219, the original relay opened
one socket instead of two on a silent, byte-identical client retry
(`red220.log`). The shared parser now treats the request port as part of
the key. Changing either that field or the SSRC invalidates eligibility.
The port never selects a destination. The server reply can report a
different mapped port.

`unit220.log` and `voice220test.log` include real loopback UDP.
The peer receives four unmodified client datagrams, each once. Only the
eligible case changes its source port once. A queued answer, mixed
payload or changed key preserves the socket. Tests do not establish
voice connectivity. The private desktop mode uses a different route
scope from the existing 90-second system trial.

On the physical x64 PC, private kit `a567c32dd` (archive SHA-256
`84a6329fb944617907e762cb6e25a027e6183e155b0704d59995c7480da0e870`)
matched all 17 files. The user launched the paired desktop client.
The ordinary `--trial 90` covered 116 IPv4 prefixes, 19:12:56–19:14:26
local time, without Geph or winws. The user stayed on Connecting.

| Observation | Result |
|---|---|
| `gw220.log` | Gateway READY at 19:13:22. This is separate from the voice socket. |
| `events220.txt`, filtered native log | Four attempts from 19:13:33 to 19:14:09, 12 sending-echo events, four timeouts, four socket failures and no success. The resolved IPv4/port pair changed once according to `-Summary`. |
| `trial220.log`, Discovery | 24 requests, 24 sends, four source-port replacements, zero matched replies or replies queued. |
| Same interval, all UDP | 114 sends, 84 receives, zero recorded UDP or Wintun drops. These totals include unrelated traffic. |
| Cleanup | Adapter removed, original IPv4 routes verified and settings digest unchanged. After the user quit via tray, no Discord or kit process remained. `--check-discord-idle` found no preview link, trial address or active driver conflict. |

The client events and relay counters have different scopes. A successful
send does not prove delivery to the server. No simultaneous physical
receive count was available in this trial. Exit 0 confirms trial completion
and cleanup only. Comparing with 219 rules out port replacement alone as
a sufficient fix here. Do not infer the point of loss or repeat the same
call test without a new observation or independent recovery method.

<a id="x64-voice-219"></a>
## Windows · Separate startup activity and voice discovery, December 16

**219.** The [218 trial](#x64-voice-218) spent two observations before
the user joined. A background socket persisted as the first pair opened.
Reject a change between the two process-checked snapshots, even when
their intersection contains two valid sockets. Count stable bindings as
before, but only inspect the newest unambiguous pair outside startup.

The [Discord layout](https://docs.discord.com/developers/topics/voice-connections#ip-discovery)
separates the 64-byte address from the two-byte port. The
[zapret2 request test](https://github.com/bol-van/zapret2/blob/v1.0.9/nfq2/protocol.c#L1467-L1482)
checks the empty address without requiring a zero port or a nonzero SSRC.
Use that distinction in the passive parser only. Count nonempty ports,
zero identifiers, header-only candidates and other 74-byte frames separately.
Do not infer any of those variants from the old unknown counter.
Portable `unit219.log`, x64 `voice219test.log` and `lint219.log` passed.

On physical Windows x64 kit `59ab80c86` (archive SHA-256
`3fb18b6b016dbe29433241f89fb1780d3dc5190b39b3dc14fee3eeacefbb702d`,
17 files verified), the user saw the same stall. `trial219.log` at
19:04:11, 19:04:22 and 19:04:38 showed two Discovery requests per
slot per window, all twelve with a nonzero port and nonzero SSRC.
No matched replies, unknown candidates or STUN requests in these samples.
A background bind coexisted with the first two measured pairs.
`events219.txt` recorded four timeouts and a fifth attempt ending at
disconnect. The mirror had insufficient media traffic for the independent
media verdict (exit 1). Adapter removal, original routes, settings and a
fresh idle check passed. The passive observations do not locate the loss.

<a id="x64-voice-218"></a>
## Windows · Classify UDP setup on the physical interface, December 16

**218.** The private x64 foreground build uses the same protocol families
as the [profile comparison](#windows-zapret-map). Its own code reuses the
existing Discovery parser, smoltcp and the signed driver. The
[STUN parser](../crates/slipstream-windows-adapter/src/bin/system/voice_protocol.rs)
checks [Binding framing](https://www.rfc-editor.org/rfc/rfc8489.html#section-5),
attribute bounds, address shape and error responses. The window can miss
early sends. Traffic outside its size and signature filter is invisible.
The numbers are partial, with a separate count of unrecognised candidates.

The [worker](../crates/slipstream-windows-adapter/src/bin/system/media_engine/native/session.rs)
prioritises pending media over the latest pair. It rechecks the signed
owner and bind generation before opening, at readout and after cleanup.
Only copies enter the [receive-only queue](https://reqrypt.org/windivert-doc.html).
There is no second driver owner. An unavailable or interrupted window
must not give a negative call verdict.

Local receipts in the [same directory as 213](#x64-voice-213) include
`unit218-final.log`, `voice218test.log`, `filter218.log`, `release218.log`
and `lint218*.log`. On the physical PC the pinned DLL accepted the filter
without activating the driver.

The subsequent private kit `01e042ed5` (archive SHA-256
`bb306a2fe391824e207a0353ccae71a26c72cb6622c9fc6a639837d891c45162`)
matched 17 files. The first launch timed out before routing. One connection
to a gateway address was still in FIN_WAIT_2. After it cleared, `trial218.log`
showed two interrupted windows during startup and a third at 18:58:21
with one unclassified send per slot and no inbound candidate. Client
events in `events218.txt` recorded 11 starts, 33 echo sends and 11 failures
from 18:58:08 through 19:00:43. The user saw a stalled connection.
Wintun's six UDP sends predated the call and stayed flat during it.
The media check lacked traffic on one origin and exited 1. Adapter removal,
route verification and the separate settings comparison all succeeded.

<a id="x64-voice-217"></a>
## Windows · Both voice sockets on the same retry, December 16

**215–217.** Physical x64, unchanged [206 kit](#x64-voice-206), same
channel, no winws. The [signed-tree observer](#x64-voice-213) ran beside
the client. Between 18:36:34 and 18:37:35 local time the client recorded
five starts, five resolutions with no change of destination, 15 echo send
events and five timeouts. The next start at 18:37:43 is excluded.

| Retry start | Wi-Fi Tx, lower / higher local port | Wi-Fi Rx | Slipstream Tunnel Tx / Rx | Scope |
| --- | --- | --- | --- | --- |
| 18:36:46 | 3 / 3 | 0 / 0 | 0 / 0 | Voice endpoint, from before both binds through 18:36:50.601. |
| 18:36:57 | 2 / 2 | 0 / 0 | 0 / 0 | Separate local port filters in one session, 18:36:57.411–18:37:01.592. Missed the start. |
| 18:37:27 | 3 / 3 | 0 / 0 | 0 / 0 | Voice endpoint, from before both binds through 18:37:34.089, past the 18:37:33 timeout. |

Both sockets appeared in the same child process. The final pair sent
at 18:37:27.379, 18:37:28.379 and 18:37:30.390 on each port. Thus three
client echo events coincided with six packets on Wi-Fi. The selected
route before and after each window was Wi-Fi. The Wintun component
was present with explicit zero counters. These packets did not reach
the [tunnel receive loop](../crates/slipstream-windows-adapter/src/bin/system/runtime.rs).
This does not locate a loss beyond the observation point or identify
the protocol. A remote reply, audio and video remain unconfirmed.

**Method.** Compare [Packet Monitor](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/pktmon-start)
metadata with adapter counters including zero rows. The calibration
found missing events in a small circular log. Use multi-file mode and
require identical totals per direction and component. For 215 and 217,
match the current voice peer and group events by local port and bind
time. Each window included four other outgoing packets outside the new
pair. Exclude these from the per-attempt table. For 216, split events by
filter ID. Recheck PID, bind times, unique port ownership and peer before
timeout. The separate observer saw both binds disappear after timeout.
No packet payload was logged. Temporary traces and the test executable
were removed. Packet Monitor stopped and its filter list was empty.

Local receipts alongside [213](#x64-voice-213) include `live215.log`
through `live217.log`, `timed215.log`, `timed217.log`, `summary215.txt`,
`events215.txt` and `clean215.log`. This was an external measurement.
[Step 2](ROADMAP.md#windows-voice-plan) still needs an integrated
observer and concurrent media checks.

<a id="x64-voice-214"></a>
## Windows · Two UDP sockets during live Discord retries, December 16

**214.** The user joined the same voice channel on the physical x64 PC.
The [206 kit](#x64-voice-206) remained active without winws. The [213
ownership test](#x64-voice-213) ran separately. No restart, route or
region change. From 18:23:00 through 18:25:25 local time, `summary214.txt`
and `events214.txt` show eight starts, eight resolutions, no destination
changes, 24 echo send events, eight timeouts and eight socket failures.
No success was logged. The next start at 18:25:30 is outside the window.

| PC local time | Evidence from the same attempt |
| --- | --- |
| 18:24:58–18:25:04 | `timed214.log` verified six descendants. The sample at 18:25:01.240 saw two child-owned IPv4 wildcard binds, none in the main process. At 18:25:04.265 both were gone, in the second of the timeout. |
| 18:25:14–18:25:20 | `pair214-0.txt` saw two new binds in the same process. The signed-tree test saw two child binds at 18:25:15.339 and zero at 18:25:21.398. The Wi-Fi counters for the lower local port and the voice peer showed 2 Tx (268 bytes), 0 Rx from 18:25:14 to 18:25:18. |

Separately, `nic214.txt` counted 6 Tx (804 bytes), 0 Rx on Wi-Fi for the
voice endpoint from 18:24:06 to 18:24:19. The window touches two starts.
Do not add those packets to the later port sample or treat a client echo
event as proof of transmission. The counters cover only their sampling
windows. They cannot establish where replies were lost or identify the
protocol from packet size. Neither audio nor packet contents were recorded.
Packet Monitor stopped, filters were empty and the temporary test directory
was removed. Next measure both ports and Wintun within one retry.

`stage213.log` records 17 matching hashes for each kit. The private
`Slipstream-x64-Discord-Voice-81c8c64b9-private.zip` (SHA-256
`a9276b31887508c685e44f7a5a26886425aa110521ae4f70bbcbed1c9545b2d9`)
was staged in `Downloads\Slipstream-Discord-Voice-213`. The call did
not test routing with this new kit. Receipts are in the same local
directory as [213](#x64-voice-213).

<a id="x64-voice-213"></a>
## Windows · Which process owns the two UDP sockets, December 16

**210–213.** [The previous observation](#x64-voice-209) could match
a file name and port but could not establish ancestry. Only the private
x64 foreground kit now checks the signed client's live process tree
and [IPv4 bind times](https://learn.microsoft.com/en-us/windows/win32/api/udpmib/ns-udpmib-mib_udprow_owner_module).
The [process checks](../crates/slipstream-windows-adapter/src/bin/system/media_engine/paired.rs)
reuse the preview's bounded ancestry walk, and the
[monitor](../crates/slipstream-windows-adapter/src/bin/system/media_engine/foreground.rs)
keeps signature and table reads off the packet loop. The
[observer](../crates/slipstream-windows-adapter/src/bin/system/media_engine/voice.rs)
excludes shared ports before filtering by process, checks the oldest bind
per PID, then requires the same row in a second snapshot. An unreadable
table reports `unavailable`. Only verified counts are printed. A change
of PID, local endpoint or creation time can produce the same count again.

| Physical Windows x64, no client restart | Result |
| --- | --- |
| `voice212testoffline.log` | 25 targeted tests passed, including live IPv4 wildcard and loopback sockets, removal, ambiguous ports, generation turnover and delayed replies. |
| `idle212.log`, 18:18:30 local | 17 kit hashes matched. The test identified six live descendants of the signed Discord client. No wildcard bindings in 30 one-second samples. |
| `voice213test.log` | A separate child of the test executable bound two real wildcard sockets. Both passed attribution and both were rejected after exit. No outbound traffic or Discord identity assumed for the fixture. |
| `voice212silence.log` | 75 s loopback with resumed voice traffic alongside a second UDP stream passed. |

The receipts live under the adapter's ignored
`target/dist/system-preview/media018/engine-native/continuity/`.
The [shared Discovery tracker](../crates/slipstream-windows-adapter/src/bin/system/voice_protocol.rs)
is used by the existing UDP relay. It cannot see traffic outside Wintun.
No production packet capture, extra service, driver lease or new route
was introduced. A bind does not establish a remote destination, protocol,
interface or audio delivery. The one-second samples can miss short-lived
binds or reuse with an identical Windows timestamp. Never infer that
the client is offline from a count of zero.

**Procedure for [214](#x64-voice-214).** With the verified kit active, the opt-in x64
test `media_engine::paired::live_signed_launch_and_descendants` can observe
wildcard binds for 30 s during a user-initiated call. Use `--ignored --exact`
with this test name and `--nocapture`. Compare elapsed changes to the
[redacted client events](../scripts/windows-preview/select_discord_voice.ps1).
Check NIC direction and Wintun separately during that same attempt. Do not
count missing observations as missing replies or combine different attempts.
A driver-free ownership check cannot change the call outcome.

<a id="x64-voice-209"></a>
## Windows · New client ports, unchanged voice destination, December 16

**209.** During a user-initiated call on the physical x64 PC, both parts
of the [paired kit](#x64-voice-206) were active without winws. The voice
control socket reached Hello and Ready. From 17:32:45 through 17:38:23
local time the native log showed 21 UDP starts, 21 resolutions of one
IP and port, 63 echo sends, 21 timeouts and 21 failed socket completions.
Zero successful completions. A second reading using `-Summary` on the PC
matched the individual event counts. The destination stayed on Wi-Fi.

| Interval (local) | Evidence |
| --- | --- |
| 17:33:27–17:34:20 | 98 process socket snapshots, six distinct ports, peak two. New pairs at 17:33:33, 17:33:49 and 17:34:06 coincided with three attempts. |
| 17:33:38–17:34:02 | NIC counters restricted to the voice destination showed 6 outbound packets and 0 inbound. |
| 17:35:28–17:35:32 | The lower of two fresh local ports, filtered together with the remote IP and port, showed 2 outbound packets and 0 inbound. |
| 17:35:44–17:35:49 | The higher port of a **new** pair to the same destination also showed 2 outbound packets and 0 inbound. |
| 17:36:44–17:37:12 | The checked-in sampler saw four distinct local ports in 50 samples. Both pairs appeared in the seconds of new UDP attempts. |
| 17:37:29 | The separate STUN control on the original Wi-Fi uplink completed in 59 ms. |

The two port-specific samples cover different attempts. Never add their
counts to the client's echo events or infer which packet corresponds
to which echo. Packet Monitor ran in counters-only mode. Verified idle
status and no filters remaining. A wrapper with a 35 s timeout cut off
one 45 s sampler before it could report. The later 28 s run used a 65 s
wrapper deadline. The measured result does not locate the loss or prove
that a particular server region is broken. Local port turnover alone
did not restore voice. An extra Wintun route on the same uplink is not
a demonstrated remedy. No change to external settings or routing.

<a id="x64-voice-207"></a>
## Windows · Voice reaches Ready and stalls on RTC, December 16

**207.** The installed Discord client and both binaries from
[206](#x64-voice-206) were running on the physical PC. The voice
control socket reached Connected, Hello and Ready before RTC Connecting.
The [native log projection](TROUBLESHOOTING.md#discord-shows-chats-and-images-but-stays-on-connecting)
on the PC gave these counts from 16:40:20 through 16:47:08 local time.

| Native event | Count |
| --- | ---: |
| UDP connect attempt | 28 |
| Resolved UDP destination | 28 |
| Sending echo | 83 |
| Three-echo timeout | 26 |
| Socket failure | 26 |
| Socket success | 0 |

The first attempt sent at +0, +1 and +3 s and expired at +6 s. Two
starts have no corresponding recorded completion. Three distinct public
addresses accounted for 2, 3 and 23 attempts. The sampled UDP destination
used the default Wi-Fi route. It was outside the current voice WebSocket
DNS answer and the desktop kit's Wintun routes. The existing UDP retry
logic only runs on datagrams received through Wintun. Neither a voice
hostname nor an address from a client log grants a route.

From 16:44:17 through 16:44:41, a counters-only Packet Monitor check
on the Wi-Fi adapter for the same UDP peer and port recorded 8 outbound
packets (1,072 bytes) and 0 inbound. The peer stayed the same throughout
the sample. Packet Monitor was idle beforehand, stopped afterwards and
the temporary filter was removed. No payloads recorded. This sample
does not identify the loss point or establish server receipt. The client
disconnected at 16:47:06. Socket snapshots collected after disconnect
cannot establish what local ports the client used during the call.

**208.** One independent STUN Binding request to the existing smoke
test's Cloudflare service returned a matching response on Wi-Fi.
The check took 66 ms. Both components of the kit were running. This
control establishes working UDP on one other destination and port.
It does not test the Discord path. A separate 130 s sample counted one
distinct Discord UDP port across 243 snapshots. No new native voice
attempt occurred in that interval. Treat this as background activity,
not evidence for or against local port reuse. The bounded sampler
subsequently returned five idle samples on the PC. No persistent monitor,
additional route, policy change or synthetic Discord request.

<a id="x64-voice-206"></a>
## Windows · First voice connection on physical x64, December 16

**205.** The installed client's five failed attempts reached the voice
WebSocket connection step. No Ready or address discovery was observed.
A separate connection to the first public voice host resolved in 7 ms
and reached TCP at 41 ms. TLS did not complete within another 6.5 s.
The launcher sent voice directly while the image hosts had a local
relay. An initial .NET proxy probe omitted the port in the Host header
and never reached the relay transport. Keep the strict parser and use
a fresh Chromium profile to exercise the actual launcher rule.

**205–206.** Each isolated browser opened one WebSocket and waited for
[Discord Hello](https://docs.discord.com/developers/topics/voice-connections)
with a positive heartbeat interval. No Identify, account, channel,
microphone, audio packets or screen sharing. The old rule is the
two-host gallery rule. Times include launching and closing the browser.

| Case | Outcome | Wall time |
| --- | --- | --- |
| First host with old rule | Timed out, zero relay opens | 15.67 s |
| Same host with desktop voice rule | Hello | 1.26 s |
| Two other hosts with desktop voice rule | Hello on both | 1.36 s, 0.96 s |
| Remaining two hosts after final test changes | Hello on both | 1.17 s, 0.95 s |

Two local connections were counted per successful browser run. Require
a valid greeting, downstream bytes, only voice opens and zero Geph opens.
No external zapret service or winws. The separate Geph process was present.
No active Geph adapter and only the Wi-Fi IPv4 default route were observed.
No Windows DNS, proxy or route edits in these tests. Local receipts in
`continuity/pc205d.log` and `continuity/pc206b.log`.

The launcher and scoped gallery both retain the short image-address
preference. A regression test failed when the new session used default
learning and passed with the media learning state restored. The voice
host never participates in that image preference. Next verify actual
desktop voice setup, inbound and outbound audio and a moving stream.

**206 delivery.** Physical Windows x64, `Downloads\Slipstream-Discord-Voice`.
Preview from `db67cef52`, SHA-256
`9596a3223dc66ecf0a62baf8ed9f23a0ef6821af934bfa59168d7e54bef2ec2f`.
Retained the previous system binary
`7dbcd0bdef56a0075962802220386d42456850da79963e00c4a74804ac158cdb`.
Private ZIP SHA-256
`7d7f55429b63cd1c1d001d534bf616e17d0be8dcabcbf822fdae2536952b9ba9`.
Verified all 17 files in the new directory, retained the old kit and
removed the transfer archive. No restart of the already running Discord.
All 25 IPv4 answers for the five voice names used the Wi-Fi interface
during subsequent route checks. Thirteen focused Windows tests and
42 JavaScript PAC cases passed. No live call or UDP result implied.

<a id="x64-media-voice-196"></a>
## Windows · One minute of voice silence with a continuous second flow

195–196 on the physical x64 PC used the
[opt-in test](TROUBLESHOOTING.md#check-windows-voice-and-video-transport-locally).
Two virtual client ports shared one peer. The Windows datagram pump
mapped them to distinct connected loopback sockets. A 1,200-byte
numbered datagram arrived every 20 ms nominally. The 160-byte stream
ran in both directions before and after the silence. Checked packet
contents, source ports, reply destination and absence of duplicate
packets. No remote call, public media traffic or user profile access.

| Run | Wall time | Silence | Longest video gap | Video packets | Voice each way | Drops |
|---|---:|---:|---:|---:|---:|---:|
| 195 | 75 s | 60,020 ms | 22 ms | 3,751 | 751 | 0 |
| 196 | 75 s | 60,019 ms | 22 ms | 3,751 | 751 | 0 |

196 also schedules the first resumed packet relative to the final
pre-pause arrival, so a late wake cannot shorten the silence. See
`continuity/system195test.log` and `system196test.log`. The test stops
at the UDP transport. Wintun, a remote voice endpoint, sound and
rendering need separate verification. The private media kit does not
add a voice route.

<a id="windows-udp-rounds"></a>
## Windows · Discord control connection and concurrent UDP, December 16

**130, physical x64.** System SHA-256
`a7dacb506dab2fb3f9415d680b04379ce263d90747f0b79344b9bd408b03b376`,
policy-based cold start and the same browser as 117. Fresh addresses,
no zapret, Geph or pins. Both 29-image profiles passed, together with
27 native downloads and both sticker catalogs. One relay error among
60 local connections. No partial gateway timeout. The upstream reset
after 21,685 bytes, all in complete records. Discord logged CONNECTED
at 05:40:30 and CLOSED at 05:41:06, with no READY observed.

The independent IP Helper trace reached zero routes and addresses at
+95,468 ms. The same disabled row was present after exit at +245,444 ms
and remained through the observer deadline at +282,023 ms. TIME_WAIT
counts on the test address reached zero at 05:42:56. No evidence
that waiting for these TCP entries to expire guarantees link removal.
Keep the check failed. Further timeout increases are not justified.
The separate PowerShell check reported no adapter, address, route,
process, test profile or staging directory. All nine file hashes and
settings matched before removing staging. New SSH sessions reset before
a later IP Helper check could run. See `continuity/compare-origins130.log`,
`gateway130.log`, `presence130.log`, `cleanup-origins130.log` and `post130.log`.

**131, synthetic late tail.** With 10,447 bytes in complete records
and 20,415 delivered as in [125](#x64-physical-125), a synthetic
3.5 s pause before the last 6,421 bytes broke the connection after
3 s. The private desktop gateway now gives that response the existing
5 s read allowance. The complete 26,836 bytes passed on loopback,
the ordinary control timed out at 20,415 and a permanent stall still
expired. Only the lengths came from 125. There is no evidence that the
real server resumed after the observed pause. This cannot recover the
reset in 130. See `red131.log`, `green131.log` and `guard131.log`.

**132, UDP fairness.** In two groups of 63 flows, the first nine
receivers in each group share 64 output slots. Eight full bursts fill
the port. Another 54 receivers on independent ports and one blocked
attempt bring the cost to 497 operations. The remaining 15 cannot
cover a send and receive burst. Previously every tick ended early
and the order repeated every second tick. One receiver per group
could stay behind a full queue indefinitely.

Both a simulated queue and a loopback test with 126 real UDP sockets
reproduced starvation of receiver 8. With the new rotation every client
received a correctly addressed reply over four ticks. The loopback
check inspects packets emitted by the stack. No user traffic, Discord
call or public server was used. All 19 focused UDP and discovery tests
passed locally, including eight more runs of the socket case. On the
physical x64 PC all 25 selected UDP, discovery and removal tests passed.
At 05:51:52, after SSH recovered, the separate IP Helper check found
no matching alias from 130. That check starts without the old LUID.
It cannot establish the time of removal. See `udp132red.log`,
`udp132patched.log`, `udp132repeat.log`, `removalpc132udp.log` and `after130.log`.

**132, physical session.** System SHA-256
`621ab01a9c9502c447e92112ab99a9dd91e3427fdcfcb975156085af7a6ea8b1`.
Same x64 PC, browser and four address sets, without zapret, Geph or
pins. First and repeat galleries at +8,153 and +40,022 ms each passed
29/29. All 27 native media downloads passed. Both catalog checks
returned 136,481 bytes. Ten peer proofs refreshed in six batches.
One gateway read reset after 22,749 bytes in complete records, no
record timeouts, 59 local connections. Five samples showed the installed
Discord client using the test adapter. CONNECTED 05:52:38, CLOSED
05:53:11, no READY. Two gateway sockets. No direct correlation of the
33-second interval with the failing socket.

Routes and address gone at +95,380 ms. IP Helper still showed the
disabled interface at +245,504 ms after exit and through the observer
cutoff at +282,079 ms. The test failed. Nine files matched before
deletion, settings unchanged, no profile, adapter, address, route,
test process or driver staging in the separate PowerShell check.
At 05:58:06 IP Helper found no matching alias. See
`continuity/compare-origins132.log`, `presence132.log`, `gateway132.log`,
`cleanup-origins132.log`, `post132.log` and `after132.log`.

**133–134, loopback and preflight.** [Windows CI b38bc7503](https://github.com/aiwaki/slipstream/actions/runs/49686959845)
passed 118 browser tests but failed the late-tail case. The server
fixture read nine of the 19 handshake bytes. It closed with unread
data and the relay got ConnectionReset after 20,415 bytes. Same result
on the physical PC. The fixture now verifies the complete flight and
shuts down its write half after a successful tail. On the same PC
it received all 26,836 bytes. The ordinary and permanently stalled
controls still expired. This fixes the fixture only.

The session now rejects an existing preview alias under the instance
reservation before media selection. It also reports relative times
for the largest gateway reset after a reply, separately from the
Discord event timestamps. Seven removal cases and eight gateway cases
passed on x64 without activating networking outside loopback. All
temporary test files removed. See `gateway133before.log`,
`gateway133after.log`, `system134test.log` and `gateway134test.log`.

<a id="x64-discord-134"></a>
**134–135, physical x64, December 16.** [Windows CI for 74d62be91](https://github.com/aiwaki/slipstream/actions/runs/49688447447)
passed 118 browser tests, 19 relay tests, 199 system tests and the
driver teardown checks. In 135 all ten small gateway and login fixtures
read the same 19-byte flight in full. All 22 media relay tests passed
on the physical PC. This test-only change did not affect the following
measurements from 134.

| Observation on the same Windows PC, no zapret or Geph | Result |
|---|---|
| Separate Edge profiles with Browser Preview at +8.35 s and +40.00 s | 29/29 each, including the animated sticker |
| System trial using the ordinary DNS answers | 27 verified transfers and both 136,481-byte catalogs |
| Installed Discord during the observed window | CONNECTED 06:00:13, CLOSED 06:00:33, no READY |
| Largest upstream gateway read reset | 20,312 bytes in complete TLS records, client input open |
| IP Helper at +95.541 s | Both IP bindings gone, no addresses or routes, link down |
| Same interface at +282.015 s | Still listed, observer failed with code 14 |

The relay delivered its last reply 19.501 s before the reset, then wrote
upstream 305 ms later. A successful local write alone cannot establish
TCP acknowledgement. Two gateway sockets were active, so the counters
do not identify which belonged to the desktop app. No media or login
error and no partial-record timeout were recorded. The failed removal
check stands. All nine temporary files matched before cleanup, settings
were unchanged and an independent IP Helper check found no alias at
06:04:59.

In 14 runs with two complete galleries (112, 113, 115, 117, 120–122,
124–126, 128, 130, 132, 134), each had at least one desktop TLS sample
in the observed adapter window. Thirteen logged CONNECTED. Only 117
logged READY or RESUMED. This is a selected set across builds and log
sampling intervals. It shows why a gallery pass cannot certify chat.

| Gateway connections including the public control | Runs | Fixed-path failures | Noninitial gateway writes per run | Runs with READY or RESUMED |
|---|---|---|---|---|
| 2 | 11 | 10 | 0 | 0 |
| 3 | 1 | 0 | 1 | 0 |
| 4 | 2 | 3 | 2 | 1 |

Counts come from `Discord ordinary connections` and `Discord gateway fixed
failures` in the original reports. The client controls when to open a new
connection. An isolated 90-second trial can record a failure and end
before the next independent connection can use its history. Retrying
a fresh trial starts with an empty history. This does not establish
which framing the client would have used on a later connection.

Local evidence in `continuity/` includes `compare-origins134.log`,
`gateway134.log`, `presence134.log`, `cleanup-origins134.log`,
`post134.log`, `after134.log`, `rollup134.csv` and `gateway135test.log`.

<a id="x64-discord-136"></a>
**136, physical x64.** The private system binary `24e94d31d` used
ordinary DNS, no zapret, no Geph. Both clean Browser Preview profiles
passed 29/29, the native checks verified all 27 transfers and both
136,481-byte catalogs. Four samples of installed-client TLS during
routing. CONNECTED at 06:10:35, CLOSED at 06:11:00. No READY.
One gateway socket reset after 19,932 bytes, all complete records.
The two gateway connections included the public control. No noninitial
gateway write. No login or media read failures.

The last completed upload was 5,918 ms after the last reply. The
three-second observation could already have fired and then been
invalidated. No matching sample survived. The reset came 19,186 ms
after that write, compared with 19,196 ms in 134. Neither interval
identifies the cause or sender of the reset.

Both IP bindings cleared at +95,715 ms, no routes or addresses. The
link alone remained at +282,040 ms. Failed with code 14. Nine files
matched before deletion, no changes in settings. Independent IP Helper
check clear at 06:15:23. Evidence in `continuity/compare-origins136.log`,
`gateway136.log`, `presence136.log`, `cleanup-origins136.log`,
`post136.log` and `after136.log`.

**137–138, controls.** Cancelling a seven-byte write after three bytes
had entered a bounded pipe gave zero accepted bytes. Counting each
accepted prefix fixed the regression, keeping a single block deadline.
Completing the block clears the partial count. A separate loopback
test writes again after 3.5 seconds of silence with no new inbound data.
Only a fresh sample on the second pause can accompany the reset.
Eight adapter checks, including missing identity, passed on Windows.
See `prefix137before.log`, `prefix137after.log`, `gateway137final.log`,
`gateway138updated.log` and `system136test.log`.

<a id="x64-outstanding-138"></a>
**138, physical x64 without zapret or Geph.** System `79af6aeb1` and
Browser Preview `54763760a`. The two galleries, 27 native transfers and
both catalogs passed again. One read reset on the gateway. All 59
connections local. CONNECTED 06:18:02, CLOSED 06:18:28, no READY.
Two gateway connections including the public control. No attribution
to a specific process based on those times.

The relay delivered 21,711 bytes of complete inbound records, then
completed another upstream write 6,388 ms later. At +3,012 ms after
that write Windows reported 21,711 inbound bytes, zero queued,
1,497 reordered, 4,828 sent, 139 unacknowledged, 556 retransmitted
and one retransmission timeout episode. The reset occurred +19,221 ms
after the write with client input open. See [Microsoft TCP_INFO_v0](https://learn.microsoft.com/en-us/windows/win32/api/mstcpip/ns-mstcpip-tcp_info_v0)
for the counter definitions. This locates a stalled upload. It cannot
identify the cause of the earlier pause in replies or who reset TCP.
Prior [90 and 91](#x64-gateway-controls) also left 139 bytes outstanding.
On this PC the total includes retransmissions. For example the 1,497-byte
first write in `continuity/compare-9.log` and `compare-10.log` produced
totals of 6,709 and 7,049 with 5,212 and 5,552 retransmitted respectively.

Slowing only the independent observer from 100 to 1,500 ms when the
link was down with both IP bindings absent did not restore timely removal.
IP state cleared at +95,404 ms, the row outlived the observer (+283,028 ms).
Nine staging files matched before cleanup, unchanged settings, independent
check clear at 06:22:19. Overall failure. Evidence under `continuity/` in
`compare-origins138.log`, `presence138.log`, `gateway138.log`,
`cleanup-origins138.log`, `post138.log` and `after138.log`.

<a id="x64-discord-140"></a>
**140, December 16, physical Windows x64, no zapret or Geph.**
[Source 603d0c294](https://github.com/aiwaki/slipstream/commit/603d0c29408eae4d3e01c0ccedbc8af6833f16f6),
system SHA-256 `709f14b705e19659e9503ef2e1e927f7be5c106a8b99da69d489426a661b4039`,
Browser Preview `54763760a`. [Windows CI](https://github.com/aiwaki/slipstream/actions/runs/49692759386)
passed 118 browser, 24 relay, 200 system tests and driver removal on
both normal and forced exit. Fifteen targeted checks passed on the
physical PC. The live trial failed independently.

| Check | Observed |
|---|---|
| Browser Preview with two fresh Edge profiles | 29/29 each at +7.033 s and +40.016 s from readiness |
| Native Windows downloads | Both Wave formats, 17/17 gallery, eight APNGs, catalogs of 136,481 bytes each |
| Gateway | Two connections including public control. No resets, record deadlines or confirmed upload stalls |
| Installed desktop log | CONNECTED 06:27:00, CLOSED 06:27:50, no READY or RESUMED |
| Last desktop samples | Eight with TLS on the trial adapter. Present at 06:27:45, IP gone by 06:27:51 |
| One gateway cancelled during shutdown | 22,781 bytes delivered in complete TLS records |
| Down adapter, no IPv4 or IPv6 bindings, addresses or routes | +95,566 ms |
| Owner gone, link still present | +245,712 ms. Observer expired at +283,257 ms with code 14 |

The close coincided with the end of routing. The byte count cannot
distinguish an idle socket from one that made progress immediately
before cancellation. There is no basis to attribute this close to the
unacknowledged write in 138, claim a successful recovery or label the
client ready. In 141 the private report retains relative ages, pending
delivery and upload prefix for the largest cancelled reply. A synthetic
test with those lengths, a later upload and competing cancellations
checks that the measurements stay together. No socket reads, Windows
counter samples or routing changes on cancellation.

A fresh IP Helper process returned 8 (matching alias) at 06:28:47 after
the trial address was gone and again at 06:30:39 after the owner exited.
This rules out a stale view limited to the long-running observer at
those two instants. All nine temporary files matched before removal.
Route, DNS and proxy digest unchanged. The independent PowerShell check
reported no adapter, IP, route, driver staging, test profile, folder or
process left. New SSH connections initially reset. At 06:37:55 a fresh
IP Helper process found no alias. Three targeted x64 tests passed on
the PC and the two temporary test directories were removed.
[CI for f85b4e7b1](https://github.com/aiwaki/slipstream/actions/runs/49693998839)
passed the 118 browser, 25 relay and 200 system tests and both driver
cleanup paths. No repeat of the live session.

Local evidence in `continuity/` includes `compare-origins140.log`,
`gateway140.log`, `presence140.log`, `concurrent140check.log`,
`afterowner140.log`, `cleanup-origins140.log`, `post140.log`,
`ssh-after140.log`, `ci140.log`, `gateway140test.log` and `loop141.log`.

<a id="x64-gateway-dates"></a>
**142, full local dates for desktop events.** The renderer log contains
several days. Filtering by file modification time and then comparing
only the time of day included an unrelated READY from December 9
at 06:32:30 in a follow-up to 140. A file written today can contain
events recorded last week. Recheck the timestamp on every matching
line. The [offline filter](../scripts/windows-preview/select_discord_gateway.ps1)
emits only the full local time to the second and one of four statuses.

The dated query on the same PC and the filter expression agreed on
368 events for December 16 from midnight through 06:39:04. No READY
or RESUMED between 06:26:11 and that cutoff. Rejoining earlier
adapter intervals by date removed one extra CLOSED each in 128,
130, 132, 134, 136, 138 and 140. The recorded 06:27:00 CONNECTED and
06:27:50 CLOSED in 140 are from December 16. Do not infer the cause
of that close from its proximity to the end of routing.

Across the 14 [two-gallery runs through 134](#x64-discord-134) plus
136, 138 and 140, sixteen had CONNECTED, only 117 had READY. Six runs
recorded a gateway reset, eight recorded at least one partial-record
timeout and three recorded neither. These are selected runs across
builds, not reliability estimates. The controls share gateway counters
with the installed client. Keep raw log lines out of receipts.
Evidence in `continuity/after140.log`, `gateway141test.log`, `ci141.log`,
`gateway-filter142.log`, `dated141.csv` and `outcomes141.csv`.

<a id="x64-discord-143"></a>
**143, December 16, physical Windows x64, no zapret or Geph.**
[Source 4ab25f9d6](https://github.com/aiwaki/slipstream/commit/4ab25f9d686bfc28b0614b080be6e364861a9cdd),
system SHA-256 `a783f8cd81815d7fea1b656bd32be37cba5b76778810164aa5457b974c158e9b`,
Browser Preview `54763760a`. [Windows CI](https://github.com/aiwaki/slipstream/actions/runs/49695038506)
passed 118 browser, 25 relay and 200 system tests, the date filter
and both driver cleanup scenarios. The private 90 s session failed.

| Check | Observed |
|---|---|
| Browser Preview | Two clean profiles at +7.481 s and +40.002 s after readiness, 29/29 decoded each, 14 local system connections each |
| Native downloads | 27 verified, including the full 471,047-byte Wave APNG on both origins early and late. Both catalog representations decoded to 136,481 bytes |
| System | 59 local connections, zero Geph, one relay error. Five fresh proofs per media origin |
| Installed Discord | CONNECTED 06:43:52, trial socket sampled at 06:43:57, CLOSED 06:44:02, no READY or RESUMED. Later CLOSED events at 06:45:32 and 06:47:02 were outside routing |
| Gateway | Two connections including the public control. One confirmed 139-byte upload stall with 139 additional retransmitted bytes. No partial-record deadline, read reset or cancellation |

The [outstanding write](#x64-outstanding-138) condition fired on
live traffic. One fixed-path failure. The outer connection kept its
address. The other selection reported no qualifying stall. Only a
partial-record deadline on an eligible connection can change peers.
The upload timeout can affect a subsequent connection's strategy
within its own history. There was no evidence of a successful retry.
These counters cannot map an individual connection to a renderer event
or identify the cause of a lost acknowledgment. With 143 added to the
[dated comparison](#x64-gateway-dates), only 117 logged READY in the
18 selected two-gallery sessions. No in-chat rendering claim.

By +95.763 s the adapter was down with both IP bindings, routes and
addresses gone. A separate IP Helper process still found the alias at
06:45:07. The observer saw the row after owner exit at +245.861 s
and expired at +283.390 s (code 14). The next fresh process at
06:47:56 reported no matching alias. The time of disappearance is
unknown. Keep the failure. All nine staged files matched before removal.
Final checks found no trial profiles, adapter, route, address, process,
driver staging or folder left. Route, DNS and proxy digest unchanged.

Local evidence in `continuity/` includes `ci142.log`, `compare-origins143.log`,
`gateway143.log`, `presence143.log`, `concurrent143.log`, `fresh-at-end143.log`,
`cleanup-origins143.log` and `post143.log`. For equal timestamps, preserve
the event order within a file as in [troubleshooting](TROUBLESHOOTING.md).
Lexical sorting can put CLOSED before READY in the same second.

<a id="x64-gateway-144"></a>
**144, acknowledgment timeout followed by a new connection.**
The [Windows relay test](../crates/slipstream-windows-adapter/src/bin/preview/relay/tests.rs)
now carries synthetic counters through the real relay. Only the first
loopback relay gets the two samples. After a complete 21,711-byte
response and a fresh 139-byte upload, the test observes one timeout
and a single fixed-path failure. No client FIN, partial record or
change to visible gateway history. A separate connection to the same
listener sent the next mode and completed a reply. This requires the
client to open a new connection. No request was retried automatically.

Both tests passed on the physical Windows x64 PC in 19.67 s over
loopback. Removed the temporary executable and directory. No driver or
live routing. The other ten reopen cases also passed on macOS. See
`continuity/gateway144test.log`, `loop144.log` and `clippy144.log`.

[CI for 6d824dce6](https://github.com/aiwaki/slipstream/actions/runs/49696775508)
passed 118 browser tests, 25 session tests including the extended
reopen case, and 200 system tests. The date filter and normal and forced
driver removal also passed. Local log in `continuity/ci144.log`.

<a id="x64-desktop-reopens"></a>
**Opportunity for a second client connection.** Matched the 18
two-gallery runs through [143](#x64-discord-143) with local desktop
events bounded by first and last positive adapter samples. Each run
verified one public gateway control. Transitions use renderer order.
The two sources do not associate individual sockets with log events.

| Total gateway opens including the control | Runs | Noninitial fixed writes per run | Runs with CONNECTED after CLOSED | Runs with READY or RESUMED |
|---|---|---|---|---|
| 2 | 15 | 0 | 0 | 0 |
| 3 | 1 | 1 | 0 | 0 |
| 4 | 2 | 2 | 2 | 1 |

In 117 and 128 the first CLOSED occurred 5 s and 16 s after the first
positive adapter sample. The next events were CONNECTED 65 s and
61 s later. In 14 other intervals with a CLOSED, 20–50 s remained
until the last positive adapter sample. The next recorded event was
another CLOSED after 90–91 s, outside those intervals. A CLOSED event
does not give the start time of a failed connection. The other two
intervals contained no CLOSED. These selected runs cannot establish a
fixed client schedule. Restarting the private owner discards the
previous session's learning. See `continuity/reopens144.csv` and
`interval144.csv`.

<a id="x64-discord-145"></a>
**145, December 16, two natural Discord opens in one physical x64 session.**
Same private system and Browser Preview binaries as [143](#x64-discord-143).
No zapret or Geph. Following [the interval comparison](#x64-desktop-reopens),
waited for a series of CLOSED events 90 s apart, then started preflight
30 s after the last one, at 06:58:02. No Discord restart, generated
retry, longer routing window or change to client settings. No active
TCP connections to the four address sets on the initial check.

| Observation | Outcome |
|---|---|
| Installed Discord | CONNECTED 06:58:34, CLOSED 06:58:40, CONNECTED 06:59:41, CLOSED 06:59:47. No READY or RESUMED. Three samples of Discord TLS via the adapter in each interval |
| Gateway | Three connections including one public control. Two outer opens, two fixed failures and one noninitial write. Two partial-record deadlines. No read resets, confirmed upload stalls, cancellations or address changes |
| Largest expired relay | 22,774 bytes received by Windows, read by the relay and delivered. 21,350 bytes in complete records. At the deadline the receive queue was empty with 0 unacknowledged and 0 retransmitted bytes |
| Two cold profiles | 29/29 decoded at each check, starting at +7.831 and +40.008 s. Each used 14 local system connections |
| Native checks | 27 media transfers verified including the 471,047-byte Wave APNG from both origins. Two catalogs decoded to 136,481 bytes each. Five fresh proofs per origin |
| Overall | Failed. 60 local connections, 0 Geph and 2 relay errors. The changed mode did not restore desktop readiness |

The largest failure stopped 1,424 bytes into the next record. The
relay had no buffered tail to forward. The counters cannot locate
a loss beyond the socket or map the larger reply to one of the two
client events. The separate CLOSED at 07:01:17 was outside routing.
No chat, terms interaction, call or stream. The prior 18-run comparison
excludes this deliberately timed observation.

Both bindings, all addresses and routes gone at +95.844 s. The original
down row was visible after owner exit at +245.968 s. A fresh IP Helper
process at 07:02:35, 256 s into observation, confirmed a matching alias
while the original observer was still alive. Observer timed out at
+283.492 s (code 14). Fresh check at 07:03:05 found no matching alias.
Do not infer a deletion time or count this as a clean exit within bounds.
All nine files matched before removal. Final checks found no trial
profiles, adapter, address, route, driver staging, process or folder.
The route, DNS and proxy digest matched the initial value.

Local receipts in `continuity/` include `phase145.log`, `compare-origins145.log`,
`presence145.log`, `gateway145.log`, `concurrent-after-owner145.log`,
`fresh-at-end145.log`, `cleanup-origins145.log` and `post145.log`.

<a id="x64-discord-146"></a>
**146, December 16, two opens with the second close at shutdown.**
Physical Windows x64, no zapret or Geph. Experimental system
`0a0d52bfcbdb1aa28dd1de8be47daf84422c65ee984f8367482761c07bb3e905`.
After [145](#x64-discord-145) the next outer gateway open kept the
initial pause while changing record length. No added connection.
The client logged CONNECTED 07:11:18, CLOSED 07:11:33, CONNECTED
07:12:35, CLOSED 07:12:37. No READY. The relay reported 139 bytes
still outstanding with another 139 retransmitted, one fixed failure
and one changed write. The second connection overlapped shutdown.
At cancellation 2,689 bytes had arrived in complete records, with
progress 1,551 ms before the sample. This trial cannot settle whether
the new write can sustain a connection. Both galleries, both catalogs
and 27 native downloads passed. 60 local connections, one error.

Releasing the owned Wintun library immediately after closing its handles
did not allow the down link to disappear within the same 150 s bound.
Addresses and routes were gone at +97.233 s. At +247.337 s the owner
was gone. At +259 s a separate process still saw the alias. The observer
expired at +283.363 s, followed by a clear independent check at 07:15:46.
Removed the early-unload experiment. The final route, DNS and proxy
digest matched and all temporary processes, profiles and files were gone.
See `continuity/compare-origins146.log`, `gateway146.log`, `presence146.log`,
`concurrent-after-owner146.log`, `fresh-at-end146.log` and `post146.log`.

<a id="x64-gallery-147"></a>
**147, independent image sources, December 16.** A synthetic DOM with
two identical blob references or a missing thumbnail replaced by
a duplicate could previously pass. The verifier now checks each
requested source, including the two distinct Wave URLs, per-origin
blob IDs, load and dimensions. Before verification the shared script
requires the final APNG response URL to equal the requested URL.
Both origins serve the same file digest. A redirect to the other
server could previously count twice. There is no evidence that the
old successful checks had actually followed such a redirect.

Browser Preview SHA-256
`b8d625ea49803ef8230be6663ffca94a4793d9214c273f0fb491374f9b967f86`,
existing private system `a783f8cd8`, same physical PC and connection.
At 07:16:03 the ten current answers were idle. With no address pins,
zapret or Geph, two separate cold profiles six seconds apart each
decoded all 29 images including both 25-frame Wave animations. All
28 connections local, no relay errors. The two-origin 26 s owner
confirmed adapter removal and original routes. Independent alias
checks clear before and after. All nine files verified before removal,
settings unchanged. The separate desktop gateway was outside this test.
See `continuity/red147.log`, `green147.log`, `url147.log`,
`compare-origins147.log`, `fresh-before147.log`, `fresh-at-end147.log`,
`cleanup-origins147.log` and `post147.log`.

<a id="x64-discord-148"></a>
**148, December 16, 90 s session without the continuous alias observer.**
Physical x64, system `f91fe6604`, browser `b8d625ea4`. Same private
test conditions, no zapret or Geph. Used the repository session
script without the additional IP Helper watcher. Preflight started
40 s after the last CLOSED. Both independent profiles passed 29/29
including both 25-frame animations. All 27 native downloads, two
catalogs and five fresh proofs per site succeeded. 60 local connections,
one error. No change to the installed app.

Discord reported CONNECTED 07:18:09, CLOSED 07:18:21, CONNECTED
07:19:22 and CLOSED 07:19:32. No READY. The relay detected one
139-byte acknowledgment stall with 139 additional bytes retransmitted.
One noninitial write. At session shutdown a cancelled connection had
22,312 bytes in complete records, last progress 9,453 ms earlier.
Cancellation in the trial can itself close the client. No evidence
for keeping the new header timing. Reverted. Keep the separate
two-record delay fix for pre-fragmented handshakes. That input cannot
reach the single-record desktop classifier and does not explain 148.

The owner still saw a stable down link on all 823 polls after removal
of the address and routes, even without the persistent external watcher.
The last observed TIME_WAIT on the test address was at 07:20:54.
The owner exited by 07:22:03. A new IP Helper process found no matching
alias at 07:22:04. This close failed its deadline. The final checks
found the original settings and no adapter, trial process, temporary
profile or files. See `continuity/phase148.log`, `compare-origins148.log`,
`gateway148.log`, `presence148.log`, `fresh-at-end148.log` and `post148.log`.

<a id="x64-discord-149"></a>
**149, December 16, early shutdown of the idle runtime.** Private x64
system `611c0f944`, browser `b8d625ea4`, same 90 s trial. Both profiles
passed 29/29. The 27 native downloads, both catalogs and ten renewals
passed. No zapret. Of 60 local connections the owner attributed zero
to Geph. An independent Geph process was present in the background
with no active Geph adapter. The same distinction applies to 147
and 148. Preflight required Wi-Fi and the settings digest stayed the same.

The installed client logged CONNECTED at 07:25:03, CLOSED at 07:25:30
and no READY. One acknowledgment timeout with 139 bytes outstanding
and 139 additional bytes retransmitted. No other relay errors. Releasing
the idle runtime immediately after the short removal deadline still
left the original down link in all 823 samples. No routes, IPv4 address
or byte changes. Removed the experiment. At 07:28:59 the independent
post-exit lookup found no alias. All nine temporary files matched before
removal. No trial address, route, adapter, staged driver, process or
profile remained. The owner failed its deadline. No extension.

Local evidence in `continuity/` includes `compare-origins149.log`,
`gateway149.log`, `presence149.log`, `fresh-at-end149.log`, `post149.log`
and `cleanup-origins149.log`. [CI for b1d2015a5](https://github.com/aiwaki/slipstream/actions/runs/49700663324)
passed 119 browser, 25 session and 201 system tests with both driver
lifecycle checks. 16 browser tests ignored. The runtime experiment
was local only.

<a id="x64-write-reset-150"></a>
**150, write reset after a complete reply.** A synthetic 5,000-byte
record and an upstream `ConnectionReset` on the next write retained
`Split5` for the same peer. The read side already skipped that retry.
The new regression checks the next mode and the absence of authorization
to switch addresses for both fixed and eligible peers. It excludes
a reply read but not yet delivered, a different error and a failed
shutdown after client FIN. The relay still keeps a client reset separate.

21 focused checks passed locally. On the physical x64 PC a separate
set of 21 checks, including Windows socket diagnostics and the new
regression, passed without zapret. The test directory was removed.
The Rust tests ran on synthetic inputs and loopback. No production
gateway connection or account access. See `continuity/red150.log`,
`green150.log` and `gateway150test.log`. A write reset and a stalled
acknowledgment are different outcomes. This does not explain 149.

<a id="x64-native-151"></a>
**151, December 16, desktop during a native-only session.**
[950b798bc](https://github.com/aiwaki/slipstream/commit/950b798bc6f7d1de33c2a802d69fa09de12b6bb9),
system `d1b4e166d`. Same physical PC and Wi-Fi, no zapret, zero Geph
connections. As in [149](#x64-discord-149), start preflight 40 s
after the last CLOSED. This time omit both browser galleries.
No account interaction.

| Observation | Result |
|---|---|
| Public media | Both Wave encodings, four APNG pairs, 17/17 gallery and two 136,481-byte catalogs verified. Both origins refreshed on demand. |
| Desktop log | CONNECTED 07:49:02, READY 07:49:03, CLOSED 07:50:25. Trial interface last seen 07:50:24. 40 samples with client TLS on the adapter. |
| Gateway | No upload stalls, fixed failures, read resets or partial-record deadlines. One cancellation at shutdown with 33,017 complete bytes. No noninitial write. |
| Six relay errors | Four on the outer login path, including three resets after data and one upload error. Two resets without a reply for other ECH names. The inner names are unknown. |
| Removal | Original down link present on all 823 polls. No routes, address or changes in byte counts. At 07:52:58 a fresh process found no matching alias. |

The connection reached READY a second after CONNECTED. The close
coincided with shutdown. This result does not attribute the change to
the write reset fix or to the absence of Edge. The successful connection
did not exercise the new retry. The 90 s trial failed on both transport
and cleanup. The settings digest matched and staging was removed.
See `continuity/phase151.log`, `compare-origins151.log`, `gateway151.log`,
`presence151.log`, `fresh-at-end151.log`, `cleanup-origins151.log`
and `post151.log`.

<a id="x64-kit-152"></a>
**152, December 16, standalone private x64 media checks.**
[Windows CI](https://github.com/aiwaki/slipstream/actions/runs/49704185755)
for the same revision passed 119 browser, 26 session and 201 system
checks and both driver cleanup paths. 16 browser tests skipped.
The local release builds in the private archive have these SHA-256 values.

| File | SHA-256 |
|---|---|
| System, media-engine | `d1b4e166d4fc328099495e0e8ef9485c40497a9d6221023cccbecbd0ddae32cd` |
| Browser Preview | `12118a1f8c0c2efeaa8e79688fdbbf7dc3b49594fdacd9f460ff03316e56bb00` |
| Private ZIP | `eca8c46287516cfb7f8db3b65399a4d1febf50526a3d7ed0e00ad11604aa6200` |

Matched all eight runtime files against the archive and the PC. A
separate status-only observer in staging was outside the archive.
No zapret or Geph routing. The native `--trial-adaptive-gallery`
verified 16/16 public assets on one address, including the complete
471,047-byte sticker in 334 ms. Zero relay errors. Independent checks
before, between and after the two runs found no trial alias.

On the same PC `--trial-adaptive-pair` and two cold Browser Preview
profiles six seconds apart verified all 58 images, including four
25-frame animations. All 28 connections used the local handoff with
zero errors. Both owners confirmed adapter removal and restored routes.
All staging, test profiles and processes gone. The original settings
digest matched. Verified the separate 4,238,239-byte ZIP on the PC.
No installer, release or normal activation change. The desktop screen
was unavailable, so no claim about the Discord picker, voice or video.
See `continuity/archive152.log`, `native152.log`, `compare-origins152.log`,
`fresh-before152.log`, `fresh-middle152.log`, `fresh-at-end152.log`,
`cleanup-origins152.log`, `post152.log` and `delivery152.log`.

<a id="x64-login-errors-153"></a>
**153, December 16, distinguish login error sources.**
The four outer login errors in [151](#x64-native-151) include three
read resets after data and one `upload`. The original counters gave
identical results for failed input and a failed upstream write.
The session report now preserves `upload` as a sum and splits it by
client input, upstream write and upstream shutdown. Only the first
terminal event counts. A loopback test verified that a reset on the
first client read sends no data to the remote peer and counts no
upstream failure. Eight focused tests passed locally and on the
physical x64 PC. Routing and the [private ZIP](#x64-kit-152) are
unchanged. The older `upload` event cannot be attributed retroactively.
[CI for 1c1515f42](https://github.com/aiwaki/slipstream/actions/runs/49707938766)
passed 119 browser (16 ignored), 28 session and 201 system tests and
both driver cleanup scenarios. The local x64 build in `continuity/app153`
has system SHA-256 `69bc916db89cb12aae9d40c915bf99fc9b513400b385d28c8fb08f30d6b9e43c`
and browser SHA-256 `7ec688c401e038179dd85bd48e381d7e13c36d1152a89c6bf3b493160f161c42`.
It has not replaced the tested ZIP or run a live desktop trial.
See `continuity/red153.log`, `green153.log`, `gateway153test.log`,
`checked153.log` and `ci153.log`.

<a id="x64-late-upload-154"></a>
**154–156, December 16, installed Discord in the background.** On the
same physical x64 PC, only the private owner ran alongside Discord.
No Edge, curl gallery, catalog checks or generated gateway requests.
The owner still performed its normal media preflight. No zapret or
Geph routing. No visible desktop, so no in-chat result.

| Observation | 154, system `69bc916db` | 156, system `474d86db2` |
|---|---|---|
| Renderer log, local time | CONNECTED 08:25:09, CLOSED 08:26:05 | CONNECTED 08:33:07, CLOSED 08:33:20, CONNECTED 08:34:20, CLOSED 08:34:24 |
| READY or RESUMED | Neither | Neither |
| Login / gateway connections | 1 / 1 | 0 / 2 |
| Gateway | Read reset after 21,679 complete bytes | One confirmed outstanding upload, one changed initial write on a new connection |
| Last open at shutdown | None | 20,910 complete bytes, last delivery 2.643 s earlier |
| Owner result | One relay error, both media counts zero. Clean removal. | One relay error, both media counts zero. Disabled link still present after 150 s. |

154 reset 55.193 s after delivery and 19.202 s after later progress.
The 3.014 s quiet sample recorded zero queued, 139 outstanding, 556
retransmitted and 1,497 reordered. The elapsed time from the reply alone
was over 39 s. The original 30 s limit excluded a second observation.
A single observation cannot establish whether retransmissions continued.

155 reproduced the missed comparison on Windows with synthetic records
and a second sample. With the bounded late check, 16 gateway tests passed
on the PC. Three readiness and reporting tests and five offline bundle
checks passed. An inert Windows fixture received exactly the session
argument and returned 17 through the optional launcher.

156 measured 139 additional retransmitted bytes against 139 outstanding.
This aggregate does not tell whether the early or late check fired.
The second open overlapped teardown. No media or login traffic was
generated to make the totals pass. Both independent post-checks found
no trial interface, services, routes or staging left. Settings matched.
See `continuity/compare-origins154.log`, `compare-origins156.log`,
the corresponding `presence`, `gateway`, `fresh-at-end` and `post` logs,
`gateway155redtest.log`, `gateway155greentest.log` and `launcher-fixture155.log`.

<a id="x64-activation-157"></a>
**157–158, December 16, desktop launcher.** 157 used 156's system
and `Discord-90s.cmd` (`db7ddc01c`) on the physical x64 PC. All ten
staged files verified. No zapret, external gallery or Geph route.
Preflight passed. Public downloads completed in 5,341 ms. A media
address was already busy before opening the adapter (oldest proof
4,334 ms). The combined check began at 4,582 ms and returned 41 busy
snapshots in 5,419 ms. No trial routes activated. The samples cannot
identify the process or establish that the same address stayed busy.
Exit 1 propagated. Adapter removal, original settings, driver and
staging cleanup verified. See `continuity/compare-origins157.log`,
`presence157.log`, `cleanup-origins157.log` and `post157.log`.

158 distinguishes expiry following a busy TCP observation from an
expired initial proof, a later read error or a clean sample arriving
too late. The launcher reserves the start prompt for the running
session. Only after a clean idle check, final media and application
lookups now overlap under the same original cutoff. This reduces the
opportunity for a new connection during DNS. It cannot release a
busy peer and 157 never reached that stage. Exact DNS comparisons,
per-route checks and all deadlines remain in force.
The regression failed on the older message. Six focused tests passed
on the Mac and physical x64 PC, including a two-party rendezvous,
stalled lookup and changed answers. See `idle158-red.log`, `idle158.log`,
`system158test.log` and `bundle158.log`. These tests did not open a chat.

<a id="x64-desktop-159"></a>
**159, December 16, Discord-only x64 startup.** The physical PC ran
the private launcher from `1d38a2fc4` with the installed client already
running in the background, no gallery client, zapret or Geph route.
The test directory contained the same eight runtime files as the ZIP
plus an independent removal observer. The first combined idle check
succeeded in 3 ms at a proof age of 4,724 ms. The fresh address checks
passed. All 20 routes activated. The launcher announced 86 s remaining.
The first observed Discord TCP connection on the trial interface and
the renderer CONNECTED both occurred at 08:53:26. CLOSED followed at
08:53:48. No READY. One gateway connection, no login or media flows.
One confirmed outstanding write (139 bytes outstanding, a further 139
retransmitted). The client did not open a second gateway connection
within the trial. No media transfer failed or succeeded inside the app.
This does not identify who dropped data or establish how a cold start
with the desktop open would behave.

Exit 1. No active trial IP by 08:54:44. The owner still observed the
same down adapter at its removal deadline, without routes, an address
or a counter change. This fails cleanup independently of the relay.
A fresh process at 08:57:16 found no adapter. All staged hashes matched,
the settings digest was unchanged and the independent post-check found
no trial processes, routes, staging or test directory. See `continuity/`
files `phase159.log`, `compare-origins159.log`, `gateway159.log`,
`presence159.log`, `fresh-at-end159.log`, `cleanup-origins159.log` and
`post159.log`.

**Private delivery.** `Slipstream-x64-Discord-90s-1d38a2fc4-private.zip`,
3,007,145 bytes, SHA-256
`2b82591da97263a529dd9d122183b94c37115fb14a7a710a019331797f290d5c`.
System `c6007c53974c2c0019a2f89317217d622705940a0999834cba3fb964d2eebf9e`.
Checked archive entries, CRC, runtime file identity and destination hash
in Windows Downloads. See `archive158.log`, `delivery158.log` and
`ci158-status.json`. This launcher includes no browser, observer or
installed update. The [cold desktop check](TROUBLESHOOTING.md) remains open.

<a id="x64-pre-route-cancel-160"></a>
**160, December 16, closing during the final address check.**
In 159 the app had about 56 seconds of routing left after CLOSED.
In 156 the next open came 60 seconds after CLOSED. The outer gateway
history lasts 300 seconds and its changed write was observed in 156.
There was no second connection in 159 to use it. Neither run establishes
a fixed retry interval or explains the missing TCP acknowledgment.

Separate startup defects were reproduced with a pending resolver and
a simulated change of the original route table during a successful
lookup. With the adapter open but unrouted, the old DNS wait was
bounded only by the selection deadline. The per-address checks could
miss an unrelated route change until after installing the temporary
routes. The session now honours the existing cancellation flag while
awaiting the final DNS answers and repeats the full pre-route check
before the first temporary route. The deadline and per-address checks
are unchanged. This does not explain the delayed link removal in 159.

Eight targeted tests passed on macOS and physical x64 Windows,
including cancellation before polling, during pending resolution and
on a matching response. No live route changes for these tests.
See `continuity/stop160-red.log`, `idle160.log`, `system160test.log`
and `clippy160.log`. The previous ZIP has not been replaced.

`9fe2926dd` private kit SHA-256
`1b103530c165a8f04d0ac8e37c359fbfa13468fe09b3001526f59c24246e8c82`,
system `51aa1ee8ccd3d38ec4f3e642101415bac09010d1194f4d6b971e8fa06de49671`.
All 13 extracted files matched before and after moving into
`Downloads\Slipstream-Discord` on the PC. Temporary ZIP and staging
removed. See `archive160.log`, `desktop160.log` and `ci160-status.json`.
No client launch or installation as part of delivery.

<a id="x64-updater-163"></a>
## Windows · Discord startup on physical x64, December 16

161 started Discord from the tray-closed state after the 90 s launcher
was ready. Four manifest attempts failed, no gateway opened. All five
updater addresses were also login peers. The previous launcher pinned
login but passed the updater through. Three other-name connections reset
before a reply and one was unfinished. Counts alone cannot pair them
with updater attempts. See `continuity/cold161.log` and `updater161.log`.

The relay initially rejected even a separately verified updater as
measured media. Regressions cover actual socket delivery, original peer,
name, well-formed ECH, DNS changes and route scope. Fourteen system
and two relay tests passed on macOS and Windows x64. See `updater-red161.log`,
`updater162relay-red.log`, `system163test.log` and `preview163test.log`.

163 used system SHA-256
`3a10c0a533a3a71ef94bad31e0b58bc7c5672c738fe99a783cef115e883d70f6`
without zapret or Geph. The existing client retried the manifest at
09:37:10 and advanced at 09:37:11. One updater connection delivered
6,422 bytes. The first gateway connected at 09:37:14. The client never
reached READY during the session. One reset followed 23,123 complete
bytes, the next connection timed out with 20,888 complete of 22,312,
and the last was cancelled with 12,458 complete. No desktop media.
The first reset showed a 139-byte upload outstanding in one sample,
3.006 s after a write 25.233 s after the reply (44.452 minus 19.219).
One snapshot cannot prove persistent loss.

Exit 1. Routes and address cleared. The down Wintun row persisted at
the 150 s deadline (823 samples). Independent observation found it
absent after exit, settings matched and the temporary kit was removed.
See `cold163.log`, `updater163c.log`, `gateway163.log`, `presence163.log`
and `clean163.log`. This run does not qualify chat, audio or streaming.

<a id="x64-gateway-164"></a>
## Windows · Gateway confirmation across 30 seconds, December 16

With a first reply at +0.900 s and a write 25.233 s later, checks at
+29.147 and +34.147 s could not confirm even a second matching sample.
The old late check counted time since the reply, the early one from
opening. The new check uses elapsed time from opening for both, retaining
the short limit when replies progress beyond 5 s. The synthetic
regression failed on the previous code on physical x64. 18 focused
tests passed after the change, including the 30 and 60 s boundaries,
no additional retransmission, non-outer sockets and loopback delivery.

On the same PC without zapret or Geph, system SHA-256
`f8aacffb3a1da5fb024c40a5bbf2cc4f97339c4d7473de4e8368c90e736d0dcd`
observed one normal reconnect. CONNECTED 09:52:08, CLOSED 09:52:52.
Two TCP samples agreed on 139 outstanding bytes with 139 further bytes
retransmitted. The local relay ended the connection as a timeout.
No new gateway connection before route teardown at 09:53:24. No READY
or application media. This confirms the stall detection, not its cause
or a recovery. There is no opportunity to change the mode of an
already established TLS stream.

Exit 1. In 163 and 164, Kernel-PnP logged device deletion 27 and 24 ms
after profile disconnect respectively. In both, IP Helper still reported
a down interface without routes or address at the 150 s deadline. It
was gone after exit. Settings matched and the temporary files were
removed. See `continuity/gateway164{red,green}test.log`, `cold164.log`,
`gateway164.log`, `presence164.log`, `pnp164.log` and `clean164.log`.

165 delivered the private `d063bde6b` ZIP, SHA-256
`7f0e2db42cfc96d6de59fb366de344b6304cd9173523a2ab489efd9cfec69a45`,
with the system executable from 164. The first transfer left the
original folder intact. The independent content check rejected that
old copy. Moving the verified extraction into place then passed
all 13 checks. Settings matched. Staging removed. Previous ZIP retained
locally. See `archive164.log` and `deliveryagain164.log`.

<a id="x64-gateway-169"></a>
### 166–169 · Desktop gateway handoff on physical x64

In 166, spacing an extra write by 35 ms failed twice. CONNECTED to
CLOSED took six seconds each time, with at most 20,356 bytes read and
18,932 in complete records. No READY. Discarded that change. See
`continuity/cold166.log` and `gateway166.log`.

169, system SHA-256
`e4b51fbe0533fc98113ec7a0c7dac29718eefb7dc55f4fae4c4050ced7204690`.
On the same PC without zapret or Geph, 22 preview and 21 system
tests passed. The [separate check](DECISIONS.md#windows-gateway-169)
handed off one original gateway connection. Discord logged CONNECTED
10:45:38, READY 10:45:39 and CLOSED 10:46:52 at session shutdown.
The desktop owned TCP on the trial adapter during this interval.
The gateway had 34,437 bytes in complete records and no partial timeout,
reset or ACK stall. No client payload or account data was needed.

CDN 1,174,414 bytes, Mirror zero, updater 6,452 bytes. Six relay errors.
Five outer login connections included two failed writes and one read
reset after a reply. No proof of visible images, sticker playback or
calls. Exit 1. IP Helper still saw the unchanged down link at 150 s
with no routes or address. The independent check after exit found no
test adapter, driver or staging and unchanged settings. Temporary kit
removed. See `continuity/{preview169test,system169test,cold169,gateway169,presence169,clean169}.log`.

<a id="x64-desktop-174"></a>
## Windows · Login, gallery and teardown on physical x64, December 16

No zapret, external media proxy or Geph route. The
[private desktop trial](DECISIONS.md#windows-desktop-174) also checks
the original login peer. It does not change installed system mode.

**171–172.** System SHA-256
`0a72a7af7d3e58d71f6444942eb54c9df5a291408c15e1d93ec680f75c56f7de`.
171 stopped on busy peers before routing. On the next natural retry
Discord logged CONNECTED at 11:07:25, READY at 11:07:26 and CLOSED at
11:08:13 as the trial ended. One gateway and one login handoff, no
observed login failure. The gateway delivered 33,547 bytes in complete
records. Two updater opens delivered 10,634 bytes. The client showed
its main window and a mandatory legal notice. No interaction with the
notice. Media counters (CDN 3,012, Mirror 0) did not qualify rendering.
No attribution of the two unrelated outer ECH resets to any hidden host.

172 exited 1. Windows still listed a down interface at 150 s with
no address or routes. Both IP interface lookups returned 1168 on
entry into grace and at expiry. Keep this failure separate from
the post-exit settings check. See `continuity/cold17{1,2}.log`,
`gateway172.log` and `presence172.log`.

**173.** Same system binary, paired public gallery. The client
reported READY at 11:14:24. All 17 native gallery files passed SHA-256,
including full animation transfers of 471,047 bytes. Ordinary Edge
passed 13/13 on Mirror including 25 frames, 0/16 on CDN. No late
profile after failure. The outer SSH deadline of 210 s cut off the
owner summary during cleanup. No verdict inferred. Owner gone and
settings matched independently after exit. See `compare173.log`,
`gateway173.log`, `presence173.log` and `clean172.log`.

**174.** SHA-256
`12d5a125374202fbc5c6791784924eddc8ac942e5853fc8b07f8852ad25db3db`.
Retire a failed login peer on observation even if the client stops
reading and the relay is later cancelled. Count client delivery.
60 focused tests on x64, strict PowerShell desktop verdict cases
and eight packaging tests passed. Only the SSH collector allowance
changed to 405 s. The owner and browser deadlines stayed the same.

| Physical PC observation | Result |
|---|---|
| Installed client | CONNECTED and READY at 11:27:32, CLOSED at 11:28:19 near trial stop |
| Live origin replies | One login handoff with 9,088 bytes and no reported upstream failure. One gateway handoff with 34,050 bytes. Updater received 10,635 bytes separately. |
| Windows curl | 17/17 gallery by digest, both Wave representations, two complete pairs of 471,047-byte animations, compressed catalog |
| Ordinary Edge | CDN 0/16, 15 pending, animation timed out without headers. Mirror 13/13, 25 frames. Late checks skipped on first failure. |
| Local routing | 37 Discord connections, zero Geph. Nine other outer ECH connections reset before a reply. This does not identify their destinations. |
| Removal | Exit 1. Stable down row in 822 samples, both IP family checks returned 1168. No routes or address left. Independent check found unchanged settings and no active trial adapter or driver. Temporary kit removed. |

See `continuity/{preview174test,system174test,compare174,gateway174,presence174,clean174}.log`.
Compare [the same-window control](#x64-media-same-window). A passing
native hash alone cannot qualify another client.

**175, private kit.** Replaced the earlier 90-second test in
`Downloads\Slipstream-Discord` with `135a39c12`. Checked the previous
13 files before replacement and the new ones after moving the folder.
The exe is identical to 174. The command file selects the desktop
trial. Archive SHA-256
`5b6c291a9c4cbd3301aae809d8ba8604a201cd34474c85682a32214b2093ab76`.
Removed staging, kept the earlier archive locally. The installed app
was not replaced. See `continuity/{archive175,delivery175}.log`.

<a id="x64-desktop-176"></a>
**176, process-scoped browser comparison.** Physical x64, same network,
no zapret, pins or Geph path. Private system SHA-256
`3a21558526eeb722964da0b09bf06b8b9fa14ebf0d44ef7b0fceded288aab81a`
with the same Browser Preview binary as 148. Kept desktop login,
gateway and the 90 s limit. Tested targeted IP Helper polling during
the passive wait instead of enumerating all interfaces at every tick.

- At +7.276 s and +46.455 s the two independent browser processes
  passed 29/29 each. Each used 14 local system media connections.
  The native gallery passed 17/17, both Wave formats, both catalogs
  and all four sequential animation pairs passed. Five fresh proofs
  per site. Compare the ordinary Edge failure in [174](#x64-desktop-174).
- Discord reported READY at 11:41:05 and CLOSED at 11:41:53. Login
  delivered 11,785 bytes, gateway 33,364. Two other outer ECH flows
  reset before a reply. 63 of 65 TCP flows classified as Discord.
  No claim about the two encrypted destinations or the chat UI.
- Last observed active TCP and UDP endpoints at 11:41:53, last
  TIME_WAIT at 11:43:23. A disabled link still appeared in the
  full table at 150 s with no address or routes. Exit 1. This rules
  out a full interface scan at each intermediate tick as a necessary
  condition for the timeout. A fresh process at 11:45:31 found no
  preview link. All nine hashes and network settings matched. Removed
  the test directory and verified the temporary driver was absent.

Receipts in `continuity/{system176test,compare176,gateway176,presence176,fresh-at-end176,clean176}.log`.

<a id="x64-desktop-178"></a>
**177–178, shared UDP peer and post-exit diagnostics.** On physical
Windows x64, two virtual clients shared one peer through real loopback
sockets. One missed discovery response triggered one voice rebind.
The receive-only stream kept its port. All eight replies reached the
right client across six simulated minutes. This does not test a live
Discord call.

The new private binary passed the argument and removal tests.
In a separate directory without the drivers, the idle check passed.
With only the trial command replaced by a controlled exit, the launcher
returned 23 after one successful idle check and 0 without a second
check on the success path. Removed the fixtures. Network settings and
all 13 existing kit hashes matched before and after.
See `continuity/{system177test,system178test,snapshot178}.log`.

**179, private kit on the physical PC.** [Windows CI](https://github.com/aiwaki/slipstream/actions/runs/49739458283)
passed for `f09f9a2a3`. Archive SHA-256
`429a36de03759bacabbb6e1fb80425c18a6719cfb7698a30926b4f707ab2bb07`,
system executable SHA-256
`22ff2b57dab8822ef8a145455abb8e8544d55fb192ab741e401600e182452a6e`.
Replaced the 175 kit in `Downloads\Slipstream-Discord` after checking
the previous files. All 13 files matched after delivery. Kept the
prior archive locally and removed staging. Ran the delivered idle
check without activating the adapter. No conflicts detected. The
settings digest was unchanged. No new desktop trial or installer change.
See `continuity/{archive179,delivery179}.log`.

<a id="x64-desktop-180"></a>
**180, PnP removal and route verification.** Read the physical PC's
Kernel-PnP and SetupAPI history between 08:23 and 11:46 on December 16.
Match event 410 to the subsequent 420 by case-insensitive device instance
ID. The 420 just before each 410 belonged to a different instance.
All 13 matching device removal sections ended in SUCCESS in 17–36 ms.
The disabled interface can still outlive that operation.

| Run | SetupAPI removal duration | IP Helper result |
|---|---:|---|
| 154 | 27 ms | Removal verified after 24,542 ms |
| 156 | 23 ms | Down interface at 150 s |
| 157 | 24 ms | Removed, failed before traffic activation |
| 176 | 25 ms | Down interface at 150 s |

The delay in 156 and 176 did not occur inside SetupAPI device removal.
The table entries offer no evidence for a second deletion request.
The cause of the residual interface lifetime is still unknown.

Previously a cleanup error suppressed a successful relay report and
a successful baseline check. The private session now reports relay,
Wintun and IPv4 baseline results separately on stderr. Only the original
process can check that baseline. Keep the same final success condition
and the existing stdout protocol. Three tests passed on physical x64
without running a tunnel. Receipts in
`continuity/{pnp180-removal,strict180,system180test}.log`.

**181, private diagnostic update.** [Windows CI](https://github.com/aiwaki/slipstream/actions/runs/49742423772)
passed for `79b870b9f`. Replaced only the executable, manifest and
instructions from 179 on the physical PC. The checked archive has
SHA-256 `e5c0f18fd66a9d67caf0464b4e31f7406dec280ac63a0ef9467de8db34680ad5`.
Verified all 13 files and the idle check, unchanged settings and
removal of staging. Trial duration and route selection are unchanged. No additional network session or update to the installed
app. See `continuity/{archive181,delivery181}.log`.

<a id="x64-desktop-182"></a>
**182, December 16, installed Discord and the delivered launcher.**
The existing desktop client was on its loading screen. Ran the verified
`Discord-90s.cmd` from 181 once on physical x64 via SSH with no zapret,
Geph routing, browser, catalog or other gallery client. The application
reconnected itself. No manual restart or reload. The only change to
launcher interaction was redirecting stdin to NUL for the final pause.

- At 12:25:54 Discord logged CONNECTED, then READY at 12:25:56.
  Windows App showed the friends view with avatars and server icons.
  The mandatory terms and policies update covered the client. No action
  on the notice. This did not establish the source of cached images.
- The owner saw one login and one gateway handoff, with 214,772 and
  36,470 bytes respectively. No recorded upstream failure on those
  handoffs. Six of eight TCP flows were classified as Discord. The
  other two carried different outer names with ECH and reset before
  replies. No hidden name attribution.
- CDN 51,888 bytes, Mirror 0. Neither met the 471,047-byte traffic
  threshold. No in-channel image or sticker check, voice or video.
  The last sample with Discord TLS through the trial was 12:27:07.
- The summary independently reported failed relay checks, unconfirmed
  Wintun cleanup and verified original IPv4 routes. A down link with
  unchanged byte counters was still visible at 150 seconds. No trial
  address or route remained. The command preserved exit 1. Its fresh
  process still saw a link. The separate read-only check at 12:29:51
  found no link, trial address or driver conflict, 14 seconds after
  the launcher exited by the PC clock. No exact removal time inferred.
  Settings and all 13 files matched. No further session on this screen.

See `continuity/{cold182,gateway182,presence182,fresh182}.log`.

<a id="x64-desktop-185"></a>
### Installed Discord after acceptance, physical x64, 183–186

- 183. The installed client reached READY at 12:34:33. Avatars were
  visible. The trial reported 5,099 bytes from CDN and none from Mirror.
  Routes restored. A down link outlasted the deadline. The independent
  check at 12:38:37 was clear.
- 184. The reconnecting client kept the destinations busy. Preflight
  ended before activation. Settings matched.
- 185. Closed the client from its tray first. Opened it once during the
  trial. CONNECTED at 12:43:16, READY one second later. Mirror delivered
  1,425,158 bytes, CDN zero. 18 unclassified connections with outer ECH
  names reset before any reply. Their inner destinations are unknown.
  A channel image was visible after teardown. No proof of a fresh load
  or a moving sticker during the window. The independent observer ended
  at 65 s. The owner still saw a down link at 150 s and exited 1.
  Routes restored. Idle check clear at 12:47:40. All 13 delivered files
  and the network settings digest matched. Local evidence includes
  `continuity/console185.log`, `gateway185.log` and `fresh185.log`.
- 186. No new desktop trial. Seven tests passed on the PC for separate
  origin, handoff and response counters and the full idle snapshot.

<a id="x64-desktop-189"></a>
### December 16 — Discord media in the installed desktop client

* 187. Two fresh Edge profiles with the per-process rule each decoded
  29/29 items and checked 25 animation frames. Both media hosts reached
  the system trial, 14 local connections per profile, no Geph. Clean exit.
* 188. Standard launch with the delivered trial. READY at 13:19:28.
  The server sticker was visible, but Scream and multiple pack icons
  failed. CDN 0, Mirror 60,894 bytes. Of 32 unmatched outer names,
  21 reset before a reply. Their destinations are unknown.
* 189. Same PC and connection, no zapret or Geph path. Started the
  signed client from a regular user session with the two-host relay.
  READY at 13:46:54. Saw Scream, pack icons, the server sticker, multiple
  animation frames in Mallow The Rascal and an in-channel attachment.
  No messages sent. Two relay TLS connections seen concurrently. CDN
  1,384,783 bytes, Mirror 0. Four unmatched resets before reply. The UI
  cannot establish whether a particular attachment was cached.

* 190. A second cold launch of the same installed client with the
  [opt-in launcher](DECISIONS.md#windows-discord-media-client).
  READY at 13:59:03. Reopened the channel, saw the attachment, Scream,
  a server sticker and icons again. All 12 Hammy Ham placeholders
  filled, and the animations advanced. Two relay TLS connections seen.
  CDN 14,816 bytes, Mirror 3,903,088. Six unmatched resets. No messages
  or stickers sent. Exited from the tray. Later process check clear.
* 191. Same 90 s owner with Discord closed. No traffic through the
  adapter, no relay errors. The expected missing-login and delivery
  failures were separate from the same delayed removal. No need for
  Discord or real chat traffic to reproduce this symptom.

188–191 returned 1. No run met the requirement for 471,047 bytes
from **each** media host. Original IPv4 routes verified. The interface
was still down without address or routes at 150 s and absent in a new
process. Settings matched. Ending the Wintun session before address
removal in 189–191 did not help and was reverted. Observer output
`ClientRelays=1` alone is ambiguous because PowerShell can wrap a null
process ID as a single entry. Only actual TLS counts are used here.

* 192. Rebuilt without that experiment, with separate client exit
  diagnostics and launcher instructions. The physical PC passed 3
  library, 13 system and 6 client tests. The package passed 9 tests.
  Two fresh scoped Edge processes reported `paired_gallery=true` and
  `exit_ok=true` with 14 and 28 system connections. The system owner
  saw 42 local Discord connections, 0 Geph, 0 relay errors, plus 28
  unknown empty connections. Total 70. This **failed** strict equality
  despite successful rendering. Adapter removal and original routes
  verified. The source of the extra connections is not yet established.

* 193. Count scheduled dial candidates separately from CONNECT requests
  in scoped galleries. No address or application data in the counters.
  Both fresh profiles reported 14 requests, 14 candidates, 14 system
  connections and successful rendering. System TCP 28, local Discord
  28, 0 Geph, 0 errors. Adapter removed and routes verified. The
  PowerShell helper passed all 17 fixtures on Windows.
* 194. A loopback test on the PC held two completed dials until the
  third candidate connected. One request yielded three connections
  carrying 0, 0 and 1 byte. Only the winner received application data.
  This reproduces a way to get empty connections. It cannot identify
  the 28 empty connections in 192. Scheduled dials may be cancelled
  before the first SYN. Do not subtract them from the owner's counts
  or use a diagnostic to relax the strict equality check.

Private receipts in `continuity/compare187.log`, `cold188.log`,
`cold189.log`, `cold190.log`, `cold191.log`, matching presence, gateway
and fresh check logs, `compare192.log`, `compare193.log`, `*192test.log`
and `client194test.log`.

**Handoff, 194.** The private x64 kit from `86c6ab144` went to a new
directory in the interactive user's Downloads. SSH uses a different
profile. Checked all 15 files after the move and after cleanup. The 13
files in the previous kit were unchanged. Removed the two-file staging
launcher from the desktop and three temporary kit directories after
digest checks. Neither client nor trial was running. The GUI observations
above used 189–190. The final package has the same two-host behavior
with revised error reporting and separate launch instructions. See the direct check below. See `archive194.log`,
`handoff194.log` and `cleanup194.log` under `continuity/`.

<a id="x64-media-198"></a>
### 197–198 · The lifetime of the two Discord windows

Same Windows x64 desktop, signed client and 15 files from 194. No
external zapret or Geph path. Both prompts showed 86 s remaining.
197 reached READY at 14:42:45. A channel attachment appeared. All
12 Smug Shiba slots showed errors when observed after the deadline.
198 reached READY at 14:47:58. Opening Smug Shiba first showed all
12 images and movement across frames. The system session finished
at 14:49:10. All 12 Clyde Bot slots showed errors by 14:50.
This bounds the observation, not the exact start of each request.
No sends. Cache state unknown.

| Run | CDN bytes | Mirror bytes | Relay errors | Verified teardown |
| --- | ---: | ---: | ---: | --- |
| 197 | 1,176,898 | 0 | 4 | yes |
| 198 | 16,368 | 5,934,383 | 4 | yes |

Both exited 1. Each missed the 471,047-byte minimum on one host and
had four resets before a reply with unmatched outer ECH. No evidence
ties those resets to specific stickers. The independent settings digest
matched and fresh snapshots were clear. Private evidence under
`continuity/` in `cold`, `gateway`, `presence` and `fresh` logs 197–198.

The worker deadline in `media_engine/native/session.rs` ends the pump
and stops flows. The regular-user relay in `preview/main.rs` stays
open with Discord after the system routes disappear. Keep the 90 s
check and test a separate [paired lifetime](DECISIONS.md#windows-discord-foreground).

<a id="x64-media-200"></a>
### 199–200 · Discord past the 90 s window, December 16

Private foreground kit `22428306c`, SHA-256
`0214086ab943bc5c7fd21c7d254bbf3dd9c9419ba349230feb0067d914ed9615`.
All 17 files matched in the interactive account. Same physical x64 PC.
No external zapret or Geph route. The system process ran over SSH.
The ordinary launcher started from Explorer. The installed client
attached at 15:13:39 and reached READY one second later. The channel
image resolved. After 15:15:00 the picker showed Clyde Bot (5 then
12 of 12) and Doggo Replies (8 then 12 of 12). Animation visible
across frames. No sends. Cache contribution unknown.

At 15:20:33 a separate scoped gallery started in a clean Edge profile.
Both packs timed out (0/16 and 0/13), 28 system handoffs, 28 local,
zero Geph. Only the run with captured child output is scored. Ten
media addresses needed fresh verification. Six batches took 2918,
1213, 876, 1323, 2815 and 1703 ms. The final one finished two seconds
after the gallery process exited. Each measurement succeeded. No
evidence that any particular unmatched reset broke a sticker.

Quitting Discord from the tray stopped the system process at 15:22:54.
Wintun removed, original IPv4 routes verified. Exit 1. CDN 341,252
bytes, mirror 45,880, below 471,047 each. Sixteen unmatched outer-ECH
resets before reply. The original settings digest matched and the
separate 15:25:14 snapshot was clean. Private logs in `continuity/`
include `cold200.log`, `gateway200.log`, `presence200.log`,
`after-window200-verified.log` and `fresh200.log`.

<a id="x64-media-201"></a>
### 201 · Concurrent media after idle

A deterministic regression first showed `Peers::recent` spreading
simultaneous speculative opens even with the same two addresses.
The [two-second window](DECISIONS.md#windows-discord-media-burst)
is local to the two-host preview. The system binary was identical
to 200. Preview SHA-256
`fa6d02b5e8bf0bcc88101830b9f1bd3c30750517908e887a4be90f81a13dad76`.
Ran the 90 s desktop trial without Discord to isolate the Edge check.
Each invocation of `--check-discord-scoped-gallery` used its own fresh
profile after the 26 s renewal threshold, with the original 12 s budget.

| Delay after prompt | Decoded | Checks (ms) | Local requests / candidates | Process wall time |
| --- | ---: | --- | ---: | ---: |
| 33 s | 29/29 | 789, 715 | 28 / 28 | 7 s |
| 69 s | 29/29 | 677, 700 | 28 / 28 | 6 s |

56 exact TLS handoffs, CDN 1,221,536 bytes, mirror 1,207,397, zero
Geph, zero relay errors. Both gallery exits 0. System exit 1 for the
two absent login and gateway connections. Wintun removed, original
routes and settings digest matched, separate snapshot clear at
15:39:44. The temporary client directory was removed. Evidence in
`continuity/red201.log`, `client201test.log`, `gallery201-33.log`,
`gallery201-69.log`, `cold201.log` and `fresh201.log`. The foreground
test in 200 also had an active client, so timing alone cannot isolate
the difference between runs.

<a id="x64-media-203"></a>
### 202–203 · Installed Discord and a fresh gallery after idle

Private x64 archive from `5645b4246`, SHA-256
`bd012c0badb5ef0c1c91cfb6f3b9e183f7b207309d5d9e88f3100c2d8bba5c38`.
In 202, the 17 hashes matched but the 90 s pairing window expired.
Moving three replacements between profiles left them with different
access rules. Recreating just those files in the destination directory
preserved all bytes and matched the other files' inherited permissions.
No policy changes. The adapter was removed after the timeout.

In 203 the system binary ran over SSH. The regular user launched
`Open-Discord.cmd` from Explorer at the prompt. Discord attached at
15:48:59 and reported READY two seconds later. A channel attachment
loaded. After the original 90 s trial boundary the sticker picker
showed Scream, a server sticker and pack icons. All 12 Cheerful Choco
placeholders filled and the animation advanced. No messages sent.
The desktop cache contribution is unknown.

At +100 s with Discord still open, a fresh Edge profile decoded 29/29
in 9 s within the original 12 s budget. The system refreshed two
addresses in 2,928 and 777 ms. All 28 gallery requests and 28 dial
candidates stayed local. Gallery exit 0. No zapret or Geph route.

The combined run delivered 1,785,518 CDN and 6,335,688 mirror bytes.
These totals include Edge. There were no media upstream read errors.
Of 54 TCP connections, 43 took the local Discord path. Of the 11
outer-ECH passthrough connections, ten reset before a reply and one
was unfinished. The counters cannot identify the inner hosts or
individual files. Keep system exit 1. Tray exit stopped system mode
at 15:52:35. Adapter removed, original IPv4 routes restored and settings
digest unchanged. At 15:53:15 the idle check passed and all 17 hashes
matched. See `continuity/cold202.log`, `repair203.log`, `cold203.log`,
`gateway203.log`, `after-window203-verified.log`, `pilot203.out`
and `fresh203.log`.

The same reset category occurred without the scoped gallery.
[197 and 198](#x64-media-198) each had four. [201](#x64-media-201)
with the gallery alone had zero unmatched outer names across 56
connections. The combined run therefore cannot establish a gallery
failure from the reset count. These totals cover shared IP routes
across applications and do not identify the originating process.

<a id="x64-media-204"></a>
### 204 · Foreground desktop without a test gallery

Same 17 files and system invocation as [203](#x64-media-203).
No zapret, no Geph route, no gallery. The signed client attached and
reported READY at 16:04:36. A channel attachment displayed. Three
game icons replaced question marks. Scream and the pack icons filled
in. Clyde Bot showed 12 slots with animation. In Wumpus & Co, Daily
Routine, the visible count went from six to twelve with frame changes.
No sends. The existing profile can serve cached images.

The system counted 17 TCP connections. Seven used the local Discord
path. All ten unmatched outer-ECH connections reset before any reply.
The sampled error count often increased about every 20 s in both
203 and 204, including before the 203 gallery started. Five-second
sampling cannot prove a common client or a retry timer. Login, gateway
and media upstream read errors were zero. CDN 313,358 bytes and
mirror 8,896 bytes both fell short of 471,047. Keep exit 1. The
combined totals from 203 cannot qualify a desktop-only run.

Tray exit stopped the session at 16:09:19. Adapter removed, original
IPv4 routes verified and settings unchanged. At 16:10:16, 17 hashes
matched, no client or preview processes remained and the idle check
passed. Evidence in `continuity/cold204.log`, `gateway204.log`,
`pilot204.out` and `fresh204.log`.

<a id="x64-renewal-burst"></a>
## Windows · Queued media checks on the physical x64 PC, December 16

**118.** Private system SHA-256
`22e37481b73e36157b03e50a1ea54dc7c2b26b318ca0f37fb1074f9520c467f8`
and the browser from [117](#x64-client-session). Original settings
matched before routing. No external client, address pins or zapret.
The early profile passed 29/29. The second at 40,015 ms passed 16/16
on the CDN and 12/13 on the mirror. Its animation request timed out.
Five renewals per site ran one at a time, 10,160 ms in aggregate. The
browser gives the entire request 12 seconds, including delivery. These
numbers describe contention, not the measured wait of any one request.
No media read errors. The failed gallery stopped the final native checks.

Changing the first mode of the separate outer gateway did not resolve
the problem. Two gateway partial record deadlines, largest 23,374 bytes
with 19,102 complete. 56 local TCP connections, zero Geph. The installed
client logged CONNECTED at 04:44:13 and CLOSED at 04:44:19. The adapter
still had a down row with no IPv4 address or routes after 150 samples.
SSH reset on fresh connections. An independent observer already running
on the PC recorded zero active trial connections, address, interface and
owner at 04:46:13. At 04:56:25 SSH recovered. The settings digest
and eight files matched, staging was removed and the separate check
found no adapter, route, IP, driver staging, process or test profile.
This does not change the failed in-process cleanup. See
`continuity/compare-origins118.log`, `presence118.log`,
`gateway118-interim.log`, `late-cleanup118.log` and `post118.log`.

**Offline control.** Two different names at the same IP reached a barrier
concurrently. Repeating the same endpoint issued one measurement. Failure
of one lane still drained the other. Joining two stop signals initially
produced a wrapped error even after clean shutdown (`stop119red.log`).
Preserving the bare interruption only when all errors are bare stops
passed the regression and still reported a failed observer close. See
`tests120.log`, `interrupted120.log` and [the worker contract](DECISIONS.md#windows-discord-session).
The native Windows [CI run](https://github.com/aiwaki/slipstream/actions/runs/49677813063)
also passed the tests for cancellation with a waiting driver and for
three kinds of queue priority. The normal and terminated child cleanup
checks cover the driver. They do not check removal of a live Wintun
link after a real Discord session.

**120, x64 on the same PC.** System SHA-256
`4c1d97242baef1227c3793aecc1e932085670f0556d04ebc06920c5ad581a854`.
Same browser, 90 s session, no pins, zapret or Geph. The PC accepted
the test after preflight waited 31,176 ms. No active connection was
closed to obtain the window. Ten exact proofs arrived in six groups
(2, 2, 2, 1, 2, 1). The group durations totalled 8,388 ms, including
the final scope check of each group. The earlier individual timings
in 118 exclude that check. Different connections and network timing
also rule out a controlled speedup estimate.

| Physical run | First gallery | At +40 s | Native downloads | Partial gateway timeouts |
|---|---:|---:|---|---:|
| 116 | 29/29 | 22/29 | Stopped after gallery failure | 1 |
| 117 | 29/29 | 29/29 | 27 and both catalogs | 1 |
| 118 | 29/29 | 28/29 | Stopped after gallery failure | 2 |
| 120 | 29/29 | 29/29 | 27 and both catalogs | 1 |
| 121 | 29/29 | 29/29 | 27 and both catalogs | 1 |
| 122 | 29/29 | 29/29 | 27 and both catalogs | 1 |

Four APNG checks in Browser Preview verified all 471,047 bytes and 25
frames each. Both profiles reported 14 local media connections. Across
the entire session 59 TCP connections used the local route. No upstream
media read error. The installed client connected at 04:58:26 and closed
at 04:58:32 without READY. One partial gateway timeout at 21,717 bytes,
18,869 complete. The down row persisted for 151 samples with no IPv4
address, routes or counter change. Mark the run failed. Original
settings matched and all staging and trial state were independently
verified absent. See `compare-origins120.log`, `presence120.log`,
`gateway120.log`, `cleanup-origins120.log` and `post120.log`.

**121, lifetime experiment only.** System SHA-256
`aa7042594781366c3e3e05eb2f8a721ce3c59855a2b9131aa95817f79c5db964`,
same browser and controller. Six renewal groups took 9,038 ms in total.
The same four animation hashes and frame counts passed. All 59 TCP
connections stayed local. The client connected at 05:01:03 and closed
at 05:01:09 without READY. The gateway stopped at 21,382 bytes,
18,534 complete. Stopping Tokio at five seconds into the same 15 s
grace took less than a millisecond. The down row remained for all
151 samples. Stopping the runtime early was insufficient. Reverted
the experiment. Independent cleanup and settings checks passed.
See `continuity/release121.diff`, `compare-origins121.log`,
`presence121.log`, `gateway121.log`, `cleanup-origins121.log` and
`post121.log`. The full trial failed despite successful public media.

For each run with paired counters, subtract the complete byte count
from the largest timed-out gateway response. The counters refer to
the same response in `Stats::observe_end`. The remainder was 1,424
bytes in 71, 78, 79, 80, 87, 97 and 115, 5,696 in 116, 4,272 in
117 and 118, and 2,848 in 120 and 121. Multiple gaps in one run
contribute only one sample. This pattern alone cannot tell whether
more data reached Windows or where the transfer stopped.

<a id="x64-gateway-gap-queue"></a>
### 122 · Did the relay leave received data in the Windows socket?

System SHA-256
`adb9c7a31409122001de80aeb234907aef9cb0908693c98133eb3463a0ad2b40`.
Same physical PC and browser, no zapret, Geph, pins or existing
connections to the selected addresses at preflight. The client logged
CONNECTED at 05:08:11, CLOSED at 05:08:16 and no READY. One read
deadline inside a gateway record. The new sample covers this socket
alone after both copy loops ended and before closing the socket.

| Observation at +5,780 ms | Bytes |
|---|---:|
| Windows TCP received | 22,779 |
| Accepted by the relay's downstream writer | 22,779 |
| In complete TLS records | 18,507 |
| In the last partial record | 4,272 |
| Still readable in the Windows socket | 0 |
| Sent but unacknowledged | 0 |
| Retransmitted | 0 |

The receive window was 65,535 bytes. The relay forwarded all data
counted by Windows. There was nothing queued to drain at that moment.
This does not establish why no more arrived or whether the client
processed the data. Compare the [healthy control](#x64-gateway-controls).

The two browser galleries started at +8,454 and +40,010 ms. All
58 images, 27 native transfers and both catalogs passed. Ten renewal
checks ran in six groups totalling 8,158 ms. All 60 connections
were local. The gateway failure remains in the verdict. The same
down adapter row remained for 151 samples without any IPv4 address,
route or counter changes. After exit all eight files matched before
removal. Settings were unchanged. A separate check found no trial
adapter, address, route, active process, driver staging or browser
profile. The later clean state does not override either failure.

[Windows CI](https://github.com/aiwaki/slipstream/actions/runs/49680423835)
ran 118 browser tests (16 ignored), 15 session tests including a loopback
queue check on a partial record and negative controls on resets, and
194 system tests. Both normal and forced driver cleanup passed.
These are separate from the live Wintun removal check.

Receipts in `continuity/` include `compare-origins122.log`,
`gateway122.log`, `presence122.log`, `cleanup-origins122.log` and
`post122.log`. These trials do not certify chat rendering or voice.

### A truncated gateway response followed by FIN

On loopback the server closed its write side during a TLS record.
The client saw the exact bytes and EOF but left its upload open.
The relay kept its upstream socket and active slot past the two
second test deadline. In a second control with 22,779 bytes and
both write sides closed, the next connection would have retried
the same mode on the same peer. Only a confirmed gap, not a FIN,
can authorize switching a gateway peer.

The private session now counts the failed EOF once before releasing
the socket. An independent connection on the original port used the
next mode. The controls cover all three gateway paths, an empty reply,
a valid half-close with a final upload and an ordinary relay outside the
session. The real timeout in [122](#x64-gateway-gap-queue) had no FIN.
Local receipts in `continuity/` include `eof123red.log`,
`eof123wire-red.log`, `eof123green.log` and `clippy123.log`.

<a id="x64-setup-drain"></a>
### 123 · Selection expiry before desktop routing

[Windows CI for 2ed76456b](https://github.com/aiwaki/slipstream/actions/runs/49681733832)
passed 118 browser, 16 session and 194 system tests, including the
partial FIN regression. On the physical x64 PC the initial 14,081 ms
wait ended before measurement. All ten media checks passed in 8,469 ms.
A separate media idle wait then took 1,047 ms. The owner reached
the combined idle check with a live adapter but expired before the
first capture route. The original log did not separate time in Windows
setup from time waiting for a busy origin.

The independent observer first saw the link with three local rows
at +23,297 ms, then the down link with no IPv4 address or route at
+24,740 ms. All rows were absent by +24,841 ms and stayed absent
for 3 s after owner exit. The nine staged files matched before removal.
Settings were unchanged and the independent post-check was clean.
No browser or Discord verdict. See `continuity/compare-origins123.log`
and `post123.log`.

In a controlled timing test, a 1,100 ms drain followed by 1,450 ms
of adapter setup at proof age 7,500 ms missed the 10 s cutoff. Letting
them overlap leaves a full 26 s window. The session now defers only
a confirmed busy TCP result and measures proof age on entry to the
combined check, busy snapshots and elapsed wait even on failure.
Other modes still drain before opening the adapter. See `red125.log`,
`green125.log` and `clippy125.log`.

<a id="x64-physical-125"></a>
### 124–125 · Successful media and unresolved gateway and link shutdown

On the same PC, both private checks passed both cold browser profiles
(29/29 each), the 27 native downloads and both catalog requests.
No zapret, Geph, DNS pins or changes to user settings. Neither run
reached READY in the installed client. Neither passed overall.

**124.** The temporary comparison kept the original outer handshake
record in the first mode. It was used once. Two other timeouts, no
record deadline, 60 local connections. No basis to keep this change.
The observer wrapper stopped waiting 30 seconds after process exit and
lost its independent samples. The wrapper now waits for the observer's
own deadline and distinguishes timeout from a negative result.
Driver and adapter lifetimes are unchanged.

**125.** [Windows CI ed70d9258](https://github.com/aiwaki/slipstream/actions/runs/49682742948)
passed 118 browser, 16 session and 195 system tests plus driver cleanup.
Physical system SHA-256
`d36e119b7a85347c72d54beaa07086d73591b548aad6a845532f053f92f44c4a`.
The initial busy wait lasted 26,888 ms. The new path deferred the
second drain at age 6,367 ms. Before the first capture route the
combined check started at age 6,628 ms and passed in 6 ms with zero
busy snapshots. Five pairs renewed all ten proofs. One error in 59
local relays. CONNECTED at 05:25:29, CLOSED at 05:25:33.

At +3,994 ms the stalled gateway had delivered 20,415 bytes, including
10,447 in complete records. Windows reported 20,839 bytes in and zero
queued. The difference does not prove a lost client write. Keep a
per-flow total of bytes returned by reads independent of both the
TCP counter and completed writes. The loopback control read seven bytes
while only three fit before client close. No extra socket reads.
See `read127red.log`, `read127green.log` and `xtests127.log`.

The independent IP Helper observer saw 23 routes on the adapter at
+34,760 ms. At +124,821 ms no IPv4 address or routes remained. The
same down link outlived the owner (+139,844 ms) and was still present
at +175,019 ms. A later empty PowerShell adapter list cannot overrule
this result. All nine staged files matched before removal and both
settings digests matched. See `continuity/compare-origins125.log`,
`gateway125.log`, `cleanup-origins125.log` and `post125.log`.

<a id="x64-link-126"></a>
### 126 · Windows kept a disabled interface for another 82.6 seconds

Same physical x64 and four host sets, no zapret, Geph or address pins.
System SHA-256
`f4a5ef60431f73f6debccae8b24c8e3fdac5d294844033e63223785a3d6e7fac`.
The experimental change to timing of the outer handshake failed.
58/58 images, 27 native transfers and both catalogs succeeded. Discord
logged CONNECTED at 05:29:34 and CLOSED at 05:29:40. An incomplete
gateway response stopped at 24,083 bytes, 22,659 in complete records,
zero queued. The experimental change was discarded.

| Time since process launch | Same interface by LUID | IPv4 routes | Addresses |
|---|---|---:|---:|
| 7,260 ms | Up | 23 | 1 |
| 97,329 ms | Down | 0 | 0 |
| 112,401 ms | Down after process exit | 0 | 0 |
| 179,945 ms | Absent | 0 | 0 |

The independent observer saw the first absent sample 82,616 ms after
the first down sample. It confirmed absence for three more seconds.
The earlier 15 s check correctly failed while the link was present.
Nine staged files matched before removal. Settings matched and the
independent post-check found no residue. See `continuity/compare-origins126.log`,
`gateway126.log`, `cleanup-origins126.log` and `post126.log`.

The old executable failed the delayed-removal regression at 15,000 ms.
All six removal tests passed on the PC after the change, including
disappearance at 82,616 ms, expiry, cancellation, traffic and changed
interface, route or address. The observation period begins after the
adapter handle closes. The 90 s traffic window is unchanged.
See `removalpc128red.log` and `removalpc128green.log`.

**128.** Private system SHA-256
`2199f2fcd767ad55d41d3a1cac07585e51b0b891e2b2a0f4ac849337395d9269`,
same browser as 117. Two complete galleries (58/58), 27 native downloads
and both catalogs succeeded. No address pins, zapret or Geph. Three relay
errors in 61 local connections, including two partial gateway timeouts.
Discord connected at 05:35:17 and 05:36:23 and closed five seconds after
each. The status observer now filters by time within the observation
window instead of retaining only the last seven matches. No READY observed.

For the largest timeout, Windows counted 23,732 bytes in, the relay read
23,732 and passed 23,732 to the internal pipe, 16,612 in complete records.
Zero queued bytes. This measures a delay on the next read. It cannot
establish what Discord consumed or identify who caused the interruption.

The independent observer saw routes and address gone at +97,396 ms,
the same down link at +187,426 ms after process exit, then no link at
+228,946 ms. Stable absence for three further seconds. The 90 s removal
check correctly failed. Original settings and all nine hashes matched.
Staging removed and post-check clean. See `compare-origins128.log`,
`gateway128.log`, `presence128.log` and `post128.log`. The longer
131,550 ms interval failed the 90 s simulated test. Six removal tests
passed on x64 with 150 s total passive observation and the same active
limits. See `removalpc130red.log` and `removalpc130green.log`.

The alternate outer start introduced after 117 did not reproduce READY
in the recorded attempts in 118, 120–122, 125 and 128. These samples
cannot rank two modes under identical conditions. Remove the speculative
override and its extra lock. Two tests failed before the change and ten
passed after it, including an independent new connection on the same
peer and expiry. See `red129.log` and `green129.log`.

<a id="x64-client-session"></a>
## Windows · Client gallery before and after selection expiry

On December 16 the physical x64 used the private system executable
with the [release-mode browser client](#x64-client-gallery). Two clean
profiles, no address pins, zapret or Geph. Discord remained open.
The system owner retained its original 90 s limit.

In 110 preflight saw no connections. A later check found a busy
destination after media selection. The owner refused to start and
no gallery ran. A later TCP snapshot cannot identify the earlier
connection. We now recheck the combined set before installation.
The late-busy wait is covered by a deterministic test. In 111 this
check returned idle after a single snapshot.

In 111 the initial gallery passed on 14 local connections. The second
started 40,018 ms after readiness and exited with code 1. The harness
discarded its negative report. Ten serialized renewals took a total
of 11,674 ms before accounting for DNS, handoff and delivery. Each
used the default 650 ms head start even after consistent measurements.
A connected socket could wait behind all remaining renewals. The page
allows 12 s for the animation and 13 s for the DOM. These costs put
the transfer at risk. They do not identify a particular failed image.

The only recorded relay error was a gateway reset after 21,710 bytes
of complete TLS records. The installed client logged CONNECTED at
04:02:14 and CLOSED at 04:02:41 without READY. There was no upstream
media read error. The adapter still existed at the owner's removal
deadline with its routes and address gone. An independent check later
found no adapter, trial routes, temporary profiles, processes or staged
files and the settings digest matched. Count 111 as failed.
See local `continuity/compare-origins11{0,1}.log`, `presence111.log`,
`gateway111.log`, `cleanup-origins111.log` and `post111.log`.

**112, same PC and deadlines.** With connected sockets ahead of new
measurements and the same per-site timing history after refresh, the
ten renewals took 7,495 ms in total. Both galleries passed, including
the one started at 40,012 ms. This covers 58 images and four APNGs
verified by digest and 25 decoded frames each. Browser Preview reported
14 and 21 local connections. All 27 native media checks and both catalog
encodings completed. No address pins. The system counted 66 local
connections, zero Geph and one gateway reset at 22,706 complete bytes.
Neither gallery certifies the installed Discord UI. Keep 112 failed.
The adapter remained down past the removal check again. A separate
watcher saw the test IP disappear. SSH dropped before cleanup could be
verified. On reconnection all eight hashes and the original settings
matched. The temporary folder was removed and the independent adapter,
route, process and staging checks were clean. See `post112.log`.

The release client now emits only two counts and two transfer outcomes
for a failed DOM check. The harness accepts only the exact shapes of
the summary and failure line and retains the bad exit code. The offline
preparer reproduced all eight staged files byte for byte. SHA-256
`3c1def3febe02ed8c5e4b2f5e7599f7ff61bb0374ba8d92005a8f0fe341646b3`
for Browser Preview and
`c761e8ca099e37fc439ad1957e6941dee4285238b91dcc0dadbfdf6ea7132290`
for System Preview. Evidence under `continuity/` includes
`compare-origins112.log`, `presence112.log` and `off112green.log`.

In 111 and 112 the gateway counters showed one connection with a
visible name and one with an ECH extension. The fixed connection
failed. Replaying the **size** of the second reset on loopback with
synthetic records exposed shared feedback. It changed the next visible
attempt even though the failed connection had an outer name. With
separate history only a subsequent connection in the same group sees
the change. The visible and fixed controls still pass. No evidence
that sharing history caused the first reset. See `outer113-red.log` and
`outer113-green.log`.

**113, rebuilt pair.** System SHA-256
`4f465a1e4eef9a719204906d47ea0cf3068d730a36cc60aff03413131c5d3fd0`,
client `a6ec13ffd9ea7d6f4c884746244c353d29916383a96e9a77df5971315514ad78`.
Idle preflight took 25.88 s. Both galleries passed (14 and 15 local
connections), including a second start at 40,008 ms. All 27 native
checks and both catalogs passed. Ten renewals took 5,603 ms in total.
60 connections, all local. No recorded relay errors. One task cancelled
on shutdown. Discord logged CONNECTED at 04:20:41 and CLOSED at
04:21:23 without READY or RESUMED. Only count the public gallery here.

The owner failed solely on Wintun cleanup. All 51 samples still
showed the same down link without routes, address or counter changes.
The independent IPv4 observer saw no address by 04:21:24. That does
not prove link removal. The later post-check found no residue and
settings matched. See `compare-origins113.log`, `presence113.log`,
`gateway113.log`, `cleanup-origins113.log` and `post113.log`.

**114 and 115.** Preflight 114 timed out waiting for idle destinations.
The new adapter check never ran. In 115 the observer waited for the last
existing connection to drain before invoking the same trial. Both galleries
passed on 14 and 21 local connections. Both catalogs and all 27 native
checks passed. Ten renewals took 5,739 ms. 68 TCP connections, all local.
Discord logged CONNECTED at 04:28:25 and CLOSED five seconds later.
One gateway timed out at 22,761 bytes, 21,337 in complete TLS records.
The original five-second check also failed with a down link, no routes
and no address. Both independent post-checks were clean.

The relay failure prevented the caller from seeing that the pump,
worker and driver had already stopped cleanly. Keep the transfer
verdict separate from the shutdown result. The trial must still fail
on the first error. The loopback control reproduces the two record
lengths and the next independent client attempt. For sessions cancelled
at shutdown, report only the count and largest gateway byte totals.
No new timeouts or feedback for a silent stream between complete records.
See `compare-origins11{4,5}.log`, `prefix115.log`, `presence115.log`,
`gateway115.log`, `post11{4,5}.log` and `gw116.log`.

**116, two Gateway attempts and late gallery failure.** System SHA-256
`1c6883f79273d812c11be18703e268548c3222cfd986461b327839255bff86b7`,
same Browser Preview as 113. The first gallery passed. The second
decoded all 13 mirror files and only 9 of 16 CDN images. The CDN pack
returned `error`. The client counted 27 media connections in the late
profile vs 14 in the first. Five mirror renewals took 4,668 ms, then
five CDN renewals took 4,873 ms. No upstream media read error recorded.
The gallery failure stopped the second native check. Keep this run failed.

The first gateway timed out after 24,187 bytes, 18,491 complete. The
second used a different mode on the original peer. At teardown it
had reached 23,686 bytes, 19,414 complete. The client reported CONNECTED
at 04:32:32 and 04:33:38, CLOSED at 04:32:37 and 04:33:40, no READY.
Both application events and gateway totals are aggregate observations.
The new removal check ran for all 151 samples with only the down
link present. A later independent check found no residue.

**Reproduction.** When Browser Preview handed a verified media socket
to System Preview, its five-second first-byte limit already ran while
the owner was checking the original peer. With an unchanged synthetic
ClientHello and a six-second server delay, the browser relay closed the
socket at 5,003 ms. Using the standard 12 s reply window for this handoff
passed the same test. No change to ordinary local requests or partial
record deadlines. The timings do not identify the wait of every request
in 116. See `late117-red.log`, `browser117.log`, `compare-origins116.log`,
`presence116.log`, `gateway116.log` and `post116.log` in `continuity/`.

**117, unchanged system executable.** Browser Preview SHA-256
`54763760acaa93e0baa9a3defabf673ce8782c9190389667835772f9a8ef647f`.
Both galleries passed with 14 local media connections each. All 27
native checks and both catalogs passed. Eleven renewals took 12,291 ms
in total. They did not all block the same connection. The order also
differed from 116. This is a positive result, not an isolated measure
of the timer's effect.

The installed client logged CONNECTED at 04:36:12 and CLOSED at
04:36:18. After a fresh connection at 04:37:23 it logged READY at
04:37:24, then CLOSED at teardown at 04:37:38. Five samples in this
second interval had a Discord connection on the adapter. The first
gateway record timeout left 23,124 bytes, 18,852 complete. The owner
counted two subsequent noninitial writes and one cancelled gateway with
31,830 complete bytes. One other timeout also counted as a relay error.
The link was present after 15 seconds. Independent post-check clean.
Keep 117 failed. This does not establish what the client displayed.
See `compare-origins117.log`, `presence117.log`, `gateway117.log`
and `post117.log`.

**Mixed transport control.** A simulated client ran UDP discovery and
3,000 round trips at 20 ms intervals through the same stack as a
471,047-byte TCP response. During the first 30 s the client did not
read the response. The writer encountered backpressure. Every UDP
payload and source matched throughout, and the client received the
complete TCP body and FIN after reading resumed. The test yields to
the Tokio runtime as the real packet pump does. It uses no Discord
account, media device or external call. See `duplex113.log` and
`udp113-check.log`.

<a id="x64-client-gallery"></a>
## Windows · Browser Preview rendering without a test executable

Trial 108 on the same physical x64 used the release-mode Browser Preview
`91980086d59cf7d078931c35ec8890e23eacb6f9ac10e7bd38e47bbc909ab3c9`
and the [same system executable as 107](#x64-media-same-window).
The script held the verified client file open while running both passes.
No zapret, Geph, address pin or separate test executable. The fresh
profiles used the client's own local listener and normal DNS.

Both passed on first load, six seconds apart. Each rendered 16 CDN
and 13 mirror images with both 471,047-byte animation hashes and 25
frame checks each. The client reported 14 local system media connections
per profile. The system owner reported 28 exact names, zero other names,
zero Geph and zero relay errors. Encrypted bytes delivered were 1,176,580
and 1,161,534 respectively. Selection took 4,994 ms. Route restoration
passed, all eight staged files matched before removal, and an independent
check found no temporary browser, profile, driver stage, adapter, test
address, route or folder. Settings matched before and after.

Local receipts live in `continuity/{compare-origins108,post108,cleanup-origins108}.log`.
`browser108-red.log` shows the old CLI rejecting the new flag.
`browser108-all.log` and `off108green.log` cover the parser, proof
boundaries and offline Windows checks. The client uses its existing
process-scoped proxy. This result does not change the ordinary Edge
result in 107 or show how the installed Discord client rendered media.

**109.** A truncated DOM ending after the opening script tag passed in
an offline test. Require closing script and body tags. Bound shutdown
of the headless child, with an owned Windows job to close its remaining
processes. No job or timeout for the normal interactive browser.
Release client `a89539d6a839784928e448d553e57a7177c3c07b45b85d091d660178c359a8a1`
rejected `--check-discord-gallery --media` on the PC with exit 1 and
empty stdout. Both fresh gallery runs again passed, with the same
28/28 connections and clean restoration, using normal name resolution.
See `browser108-truncated-red.log`, `browser108-bounded-green.log`,
`compare-origins109.log`, `cleanup-origins109.log` and `post109.log`.

<a id="x64-media-same-window"></a>
## Windows · Two Edge profiles during the same media trial

On December 16, trial 107 started two disposable x64 Edge profiles together.
The first used normal resolution. Only the second used one currently verified
address per name in its own process. Both used the same two public galleries,
26 s Wintun window and system binary from `71ab45948`
(SHA-256 `74ba1ce445a4372f0629d379822c91e5c44387a4203a6efbbf22e8d79d43efc5`).
No zapret, separate proxy or Geph route. This mixed control is a failed
trial, not a qualification of either two-profile mode.

| Resolution | CDN | Mirror | Animation progress at the CDN |
|---|---|---|---|
| Ordinary | 0/16 | 13/13 | timeout, no headers or bytes observed by XHR |
| Verified per name | 16/16 | 13/13 | HTTP 200 and all 471,047 bytes |

All three successful animations matched SHA-256 and 25 frame checks.
The two mirror transfers finished on different peers. Across both profiles
the relay counted 21 exact TLS names and seven unmatched outer names with
ECH. All seven reset before a reply. These aggregate counters cannot
identify the encrypted destination or assign an individual socket to a
profile. Address selection and the browser's TLS behaviour can both vary
when overriding resolution. Preserve the original peer for unknown names.

Do not equate a zero XHR status at timeout with the earlier 24 KB stall.
The page now records the highest observed progress before terminal events.
The offline check kept `body-200-23601` after a timeout. No partial proof
replaces the size, digest or decoding checks. The adapter was removed,
original routes verified, settings digest unchanged, all test files removed
and the independent post-check clean. See local `continuity/compare-origins107.log`,
`cleanup-origins107.log`, `post107.log`, `off107{red,green}.log` and `peak107.cjs`.
The installed Discord app and ordinary system activation remain separate.

<a id="x64-disposable-probe"></a>
## Windows · Closing a cancelled or incomplete public measurement

The ordinary measurement already requested an immediate socket close on
failure. The engine kept its exclusive reservation until the observer
and owner finished, then dropped it normally even for an incomplete
response. Windows could still be waiting for the peer to close during the
next idle check. Share the guard on this existing handle. Keep verified
responses on normal TCP shutdown. No change to client sockets, route
selection, proof lifetime, cancellation or the priority of cleanup errors.

A loopback peer saw EOF on an incomplete sample before this change.
With the guard the peer saw EOF after success and reset after a short
sample or a cancelled request. Setting zero linger remains best effort.
The local engine suite passed 62 tests and the x64 Windows binary passed
Clippy. See `continuity/pending106{red,green}.log`, `engine106.log` and
`cross106.log`. This is a socket test. It does not explain the down
interface row in 98, SSH loss in 105 or the unmatched TLS connections.

[Native Windows CI](https://github.com/aiwaki/slipstream/actions/runs/49665138558)
on `71ab45948` passed the new test, both teardown paths and all
three test groups (114 browser, 13 session, 183 system, 16 browser
tests ignored). On the physical PC, `pendingpc106.log` covers this
test and 17 UDP and adapter tests, all successful. The test binary
was removed. No live call, stream, route or driver change for this
check. The later x64 system build has SHA-256
`74ba1ce445a4372f0629d379822c91e5c44387a4203a6efbbf22e8d79d43efc5`.
It has not been installed or qualified for normal startup.

<a id="x64-media-socket-options"></a>
## Windows · Use the same media socket settings in tests and delivery

The public engine measurement requested the [existing four-second
limit](DECISIONS.md#windows-media-writes) for unacknowledged uploads,
while the short and session delivery paths only enabled TCP_NODELAY.
All three now use the same function after admission and before the
first write. Require an exact match between the site's name and the
local media policy. Neither a shared address nor an unknown name qualifies.

Physical x64 loopback reproduced a zero TCP_MAXRT on a fresh delivery
socket configured with TCP_NODELAY alone. Both exact names then passed
readback at four seconds. A different name or route left the other
socket unchanged. The test also exchanged data across five seconds
of idle time. This covers a missing option. It cannot explain a gateway
or other-name reset. Receipts `socketpc100{red,green}.log`, `continuity/`.

**100, physical x64.** Executable SHA-256
`6b96dad1c556a90cc735ddb67b51d1ea36643c11f839c080c856b47626b4054f`
also tried releasing the Wintun library before checking the tables.
The 32-second idle check expired before activation. Existing client
connections remained open. Settings unchanged. No adapter, route,
driver stage, profile, process or test directory remained. See
`compare-origins100.log`, `presence100.log` and `post100.log`.

**101, same executable, ordinary Edge.** Waited for idle peers outside
the trial. On the first check after startup, preflight took 33 ms.
23 early native media checks passed. The first gallery again showed
13/13 on the mirror and 0/16 on the CDN. 15 pending and the animation
XHR timed out. Seven connections with a different outer name and ECH reset before data
and one gateway read reset after data. Desktop CONNECTED at 03:22:53
and CLOSED at 03:23:40 without READY. No second profile or late checks.

The independent observer saw the row down at 03:24:15.196 and absent
at 03:24:21.829. The process was gone by 03:24:20.151. Early DLL release
did not prevent this failure and was removed. The five-second check
and its three required absences remain. Settings and post-checks clean.

**102, media only.** Same binary with `-BothSites -TwoProfiles`, ordinary
resolution. No login or gateway routes. Two simultaneous clean Edge
profiles each had 15 CDN images pending and one CDN animation timeout.
Both passed all 13 mirror images and the 25-frame proof. 14 exact TLS
names, 14 connections with a different outer name and ECH, all 14 of the latter reset
before a response. Zero CDN delivery bytes, 1,162,542 mirror bytes.
This reproduces the gallery problem independently of a Discord login
or gateway failure. It does not identify the hidden hosts. Adapter and
route verification passed. Settings matched and post-checks clean.

Local `continuity/` receipts include `compare-origins{101,102}.log`,
`gateway101.log`, `iphelper101.log`, `teardown101.log`,
`post{101,102}.log` and `unload100.diff`.

<a id="x64-media-visible-names"></a>
## Windows · Same system binary with and without Browser Preview

Physical Windows x64, no zapret, no Geph route and no browser address
pins. Each trial used two clean profiles, ordinary name resolution and
a separate 26-second owner. System SHA-256
`e9b4f2b5e6bc216203107f5f250337d3911b1d5059d46f56ca3eb9849a633d1d`.
The independent Wintun unload experiment in 100–102 is absent here.

| Trial | Client | CDN | Mirror | Exact TLS names | Other outer name with ECH |
|---|---|---|---|---|---|
| 103 | Browser Preview, six seconds apart | 32/32 | 26/26 | 28 | 0 |
| 104 | Same with per-image assertions | 32/32 | 26/26 | 28 | 0 |
| 105 | Ordinary Edge, two concurrent profiles | 0/32 | 26/26 | 14 | 14 resets before delivery to the client |

104 used Browser Preview test SHA-256
`6bcf0aad0bd583090e70b02e8ea3ac91be01a14f3013a276db97c77054c4b2e7`.
Reproduced a false pass by swapping dimensions between a thumbnail and
an animation. Require each image to have the expected size and an actual
source, including a loaded blob for the animation. Both profiles verified
the two 471,047-byte files and decoded 25 frames per animation. All 28
connections used the system media path. No relay errors. Both 103 and
104 restored routes, matched the settings digest and passed cleanup.

105 reproduced 102. Each profile still had three avatars and twelve
thumbnails pending on the CDN. Both animation requests there timed out.
The admitted CDN sockets delivered zero bytes, the mirror 1,161,612.
Adapter removal and original routes passed. SSH reset on the separate
post-check, then recovered. At 03:41:55 the settings digest matched
and all seven files matched before deletion. At 03:42:20 no test
profile, adapter, route, IP, process, driver stage or test folder remained.
No repeat trial. Offline, the same PC reproduced a false positive with
a non-blob animation source and rejected it after the PowerShell fix.

The different clients and timing matter. These counts do not establish
the inner names or prove why the earlier 24 KB transfers stopped.
A CONNECT proxy can preserve a visible destination in this control.
For transparent routing, preserve the original peer on unmatched names.
Neither client demonstrates rendering inside the installed Discord app.

Local `continuity/` receipts include `compare-origins{103,104,105}.log`,
`gallery104{red,green}.log`, `post{103,104}.log` and
`cleanup-origins{103,104,105}.log`. The follow-up receipts are
`late-cleanup105.log`, `post105.log` and `off106{red,green}.log`.

<a id="x64-edge-image-state"></a>
## Windows · Distinguish incomplete transfers and missing images

**99, ordinary Edge on physical x64.** Used the same Rust binary as
[96](#x64-login-isolation), without the extra adapter wait. No zapret,
Geph or forced answers. The previous gallery counted dimensions across
a whole site. A snapshot with a thumbnail in place of the animation
could pass. Reproduced on Windows, then verified per-kind counts,
actual sources and a completed animation request in addition to both
hashes. Failure reports include only fixture categories, counts and
a bounded event label. No additional downloads.

After 5.45 s waiting for idle peers the 17-file native gallery and all
23 early native media checks passed. In the same session ordinary Edge
completed all 13 mirror images, including 25 frames. The three CDN
avatars and twelve thumbnails were pending at snapshot time, and the
CDN animation request had timed out without returning any bytes.
No second profile or late native checks after the gallery failure.
Nine outer ECH connections with a different name and one other name
reset without a reply. Two login reads reset after data. These aggregate
counters cannot attribute a hidden name to a particular request.
The installed client reported READY and READY_SUPPLEMENTAL at 03:17:00
and CLOSED at 03:17:41 on teardown. No desktop UI claim.

Independent IP Helper sampling found the interface down at 03:17:41.926.
.NET no longer listed it at 03:17:42.036. Process absent at 03:17:46.960,
IP Helper row first absent at 03:17:48.960. Both [98 and 99](#x64-removal-observation)
showed the same row in another process beyond the respective deadline.
The timing suggests testing resource lifetime before verification.
Post-check clean. Receipts in `continuity/` include `off98{red,green}.log`,
`compare-origins99.log`, `iphelper99.log`, `teardown99.log`, `gateway99.log`
and `post99.log`.

<a id="x64-removal-observation"></a>
## Windows · Observe late removal separately from network activity

Trials [92](#x64-cold-session-edge), [94](#x64-session-reset) and
[96](#x64-login-isolation) each reported a down interface row with
unchanged counters and no remaining IPv4 address or route five seconds
after close. Independent checks later found no adapter.
[Wintun 0.14.1](https://github.com/WireGuard/wintun/blob/0.14.1/api/adapter.c#L171-L188)
uses [SwDeviceClose](https://learn.microsoft.com/en-us/windows/win32/api/swdevice/nf-swdevice-swdeviceclose),
which can return before Plug and Play completes removal. This alone
cannot identify what delayed the IP Helper row on this computer.

A deterministic Windows test clearing the last row at 6.1 seconds
failed at 5.0 seconds on the prior code. Six removal tests passed in
a temporary comparison that allowed a further five seconds of passive
observation only for an unchanged down row with no address or route,
including a row which never cleared, newly appearing routes, index or
byte counter changes, cancellation and ordinary mode. Local receipts
`continuity/removalpc97{red,green}.log`.

**97, physical x64.** [CI b6afaef68](https://github.com/aiwaki/slipstream/actions/runs/49658857737)
passed 114 browser, 12 session and 182 system tests plus ordinary and
forced driver cleanup. The temporary comparison used binary SHA-256
`31980d1d310f4d96b4c18c8d40c8cfa7ad60aa1713038f0386b9610a6c2d6d2a`.
No zapret, Geph or address override. All 27 native media checks and
four origin controls passed, including eight complete 471,047-byte
APNGs. The installed client connected at 03:06:24 and 03:07:30 with no
READY. One gateway transfer timed out inside a record after 22,777
bytes, 21,353 in complete records.

The .NET interface disappeared by 03:07:47.492. IP Helper still returned
the adapter for all 101 samples over ten seconds with no route, address,
index change or counter change. Independent checks confirmed no trial
address, adapter, route, process, profile, staging directory or test
directory after exit. Settings matched. Increasing the timeout alone
did not resolve this failure. Receipts in `continuity/` include
`compare-origins97.log`, `gateway97.log`, `teardown97.log` and `post97.log`.

**98, independent IP Helper observer.** The same executable and
network conditions as 97. All 27 native media downloads and four origin
checks passed with zero recorded relay errors. The client logged
CONNECTED at 03:11:50 and CLOSED at 03:12:58 without READY. One task
cancelled at teardown. The ten-second check still failed.

A separate process sampled `GetIfTable2` every 200 ms. It tracked the
original Slipstream interface by LUID even if its name changed. It saw
the row down at 03:12:58.249 and first absent at 03:13:09.695. The .NET
view was already empty at 03:12:58.384. The other observer therefore
confirmed the row outside the test process for about 11.4 seconds.
No stale row was accepted and the extra five seconds were removed.
Post-check clean. See `iphelper98.log`, `teardown98.log`, `gateway98.log`,
`compare-origins98.log`, `post98.log` and `settle97.diff` in `continuity/`.

<a id="x64-login-isolation"></a>
## Windows · Login selection and queued voice discovery

[Windows CI f77717bf6](https://github.com/aiwaki/slipstream/actions/runs/49657217057)
passed 114 browser, ten session and 180 system tests and both driver
cleanup paths before the changes below.

[Trial 94](#x64-session-reset) reported four resets on the login
path with an ECH extension. In loopback, a reset on the same peer
revoked a visible login preference. In the other direction, a 278,613
byte response created a preference without any visible login progress.
Both assertions failed before isolating this session history. A real
reset on the preferred path still revokes it. Eight login tests passed
locally and on physical Windows x64. These cases establish a bug in
shared feedback. The transport resets themselves remain unexplained.

Separately, a discovery retry followed by different client traffic in
one pump tick could change the local UDP port before inspecting the
tail. Reproduced with a loopback receiver even when the last packet
was discarded at capacity. The queue now checks for mixed data before
applying the limit. Tests compare source ports, datagram contents and
order, including different SSRCs and samples at 749 and 750 ms. No
increase in queue size or number of sends. Only matching, unanswered
discovery remains eligible. This does not establish call continuity.

**95, physical x64.** A busy destination prevented preflight for 32 s.
No adapter opened. Passive checks showed already established Discord
connections. No socket was closed to make the test run. After the
destinations became idle, the next build included both fixes. 28
focused native tests passed. Local receipts in `continuity/` include
`learn95-red.log`, `loginpc95.log`, `sessionpc96.log` and
`compare-origins95.log`.

**96, 03:00–03:02 local.** No zapret, Geph, address override or Edge.
Executable `7ba887fe3494927a2e2cac8097fb0d50811e56e48907e3ccdf6f70c4b141edec`.
On the first idle check, preflight took 30 ms. 27 native media files,
four origin controls, two fresh proofs and 26 exact media connections.
All login and gateway read error counters were zero. Three changed
login addresses and one outer ECH login. Two tasks were cancelled at
shutdown. The installed client logged CONNECTED at 03:01:26 and CLOSED
at 03:02:23 without READY. No conclusion about desktop rendering.

The only reported trial error was the same delayed adapter row as
in 94. The .NET network interface view showed no adapter at 03:02:23.304.
IP Helper still saw its LUID for 51 reads with no address, route,
counter change or index change. Neither a disconnected state nor a
different API's absence proves deletion. Independent post-check found
nothing left. Settings digests matched. See `continuity/teardown96.log`,
`compare-origins96.log`, `gateway96.log` and `post96.log`.

<a id="x64-session-reset"></a>
## Windows · Session write errors and trial 94

A reset from any of the three initial media socket writes propagated
through the owner to the shared worker. This closed the channel for
unrelated clients. Tests reproduced this failure and distinguished
socket resets from observer errors with the same OS code. The worker
now completes observer and owner cleanup, replies to the affected
client and serves the next request. The failed attempt remains visible.

Physical x64 on December 16, no zapret or Geph, binary SHA-256
`6f034e9375e215100e716111e6f42d642675fb0d47c74dd7ca72019f67c4952a`.
Ten continuity tests passed. Two disposable Edge profiles pinned to
the current answers rendered 29/29 each. First gallery +8,198 to
+11,301 ms, second started at +40,014 ms. All four APNGs and
25-frame alpha checks passed. Native checks passed 27 media transfers
and four controls. Fresh proofs CDN 2, mirror 1. Discord reported
CONNECTED and READY at 02:53:01 local, CLOSED at 02:54:27 on teardown.
No visible desktop media or voice assertion.

The trial failed. 81 TCP connections, 70 exact media, seven login,
two gateway, two unmatched outer ECH. Both unmatched connections reset
before reply. Four login connections classified as `OuterEch` reset
after reply, the largest had 2,775 complete bytes. All three changed
login peers completed without a reported reset. No gateway reset.
The login counter named upload counts errors, not byte volume. No
evidence of a socket write reset in this run. The adapter row was still
down with unchanged counters at five seconds (51 samples). No residual
address, route, adapter, process, test profile, driver stage or folder
on independent check. See `continuity/{compare-origins94,gateway94,
presence94,post94,cleanup-origins94}.log` in the local trial outputs.

Subsequent build `e09a9819ba507d112d7652a187a326a8b78efe5efe7c51d59e7affbec34183c7`
records the write reset before handing the result to a caller that
might disconnect without reading it. Final drain now also reports late
task panics. The old drain lost the panic in a deterministic test.
13/13 native x64 tests passed in `continuity/resetpc94b.log`.
The network observations above belong to the earlier build only.

<a id="x64-cold-session-edge"></a>
## Windows · Two cold galleries in the 90-second Discord session

[Windows CI 756b0cacd](https://github.com/aiwaki/slipstream/actions/runs/49654055646)
passed 114 browser, ten session and 174 system tests, including the
[handoff regression](#x64-media-handoff), and both driver cleanup cases.
The following physical trials added passive timeout diagnostics and
two disposable Edge profiles to that source. No zapret or Geph routing.
Executable SHA-256 `e4bee2fe70a73010e1ffa54626bded47dccf0e9774f90248bdd2b8a475798c7a`.

**92, current answers pinned for Edge only.** Cold profiles started
at +7,224 and +40,013 ms. Both decoded 3/3 avatars, 24/24 thumbnails
and 2/2 full animations. All four APNG hashes and four 25-frame alpha
hashes matched. The 27 native files and four origin checks also passed.
One CDN and two mirror proofs refreshed. All 73 connections were local.
68 exact media names, zero unmatched names. The aggregate encrypted
byte totals (3,932,904 and 3,572,918) include native traffic and cannot
certify a specific process.

The installed client logged CONNECTED at 02:43:28 and CLOSED at
02:44:24. No READY. One gateway reset after 21,710 complete bytes.
The test failed. At teardown the adapter row remained for all 51
observations, with the same index and no counter changes. Windows
reported [OperStatus 2 and MediaConnectState 0](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/ns-netioapi-mib_if_row2)
throughout (down, media state unknown). No remaining address or route.
The subsequent independent check found no adapter or temporary profiles.

**93, ordinary resolution, same executable and gallery.** Edge decoded
13/13 from the mirror, including the full animation, and 0/16 from
the CDN. The first gallery therefore failed. No second profile,
late downloads or late catalog in this case. All 23 early native
media downloads completed. The adapter recorded 30 exact media names.
Seven connections with a different outer name and ECH reset before
any response. This does not identify their hidden names or explain
which individual resource failed. Keep these connections on the
original peer. Another gateway connection reset independently after
21,379 complete bytes. CONNECTED 02:46:56, CLOSED 02:47:29. No READY.
Adapter and route cleanup passed. Zero remaining temporary profiles,
routes, processes, driver stages or test folders after either trial.
Both settings digests matched.

The [follow-up timing check](DECISIONS.md#windows-cold-session-edge)
also enforces at least 27 seconds from the **end** of the first gallery.
Trial 92 measured the two start times only. An offline Windows test
simulated a first gallery finishing at +21 seconds and checked that
the next cannot start before +48 seconds. Five x64 cleanup tests cover
the original removal rules, deadline and diagnostic counters. Local
receipts in `continuity/` include `compare-origins{92,93}.log`,
`gateway{92,93}.log`, `post{92,93}.log`, `teardown93.log`,
`removalpc92.log` and `off94.log`.

<a id="x64-gateway-controls"></a>
## Windows · Separating gateway progress from shared-address resets

[Windows CI 633b06227](https://github.com/aiwaki/slipstream/actions/runs/49650855242)
passed 114 browser, ten session and 172 system tests and both driver
cleanup cases. These comparisons used separate builds of that source
on the physical x64 PC on December 16. No zapret or Geph routing.
The installed application and user profiles were unchanged.

**88, first burst.** SHA-256
`0ba096b57aa1e66dc7bc50e474673fa01f15d24b65d065314022032cdd737f8b`.
Applied the existing six-millisecond first-burst collection only on
the fixed gateway in a private build. No additional write arrived
during collection. The client logged CONNECTED at 02:25:08 and
CLOSED at 02:25:37 without READY. One read reset after 30,348 ms
and 21,690 bytes of complete records. No reason to change the default.

**89, passive counters.** SHA-256
`42c4c94431c72f33cb1aec8d4f56994bf86cfe87f43c89b145f3d49ffadf2db9`.
The original framing with socket counters reached READY and
READY_SUPPLEMENTAL at 02:28:10, then CLOSED at adapter teardown at
02:29:27. The fixed gateway read all 34,254 bytes reported by Windows.
Last data at +59,713 ms. At +78,766 ms, zero queued bytes, unacknowledged
bytes, retransmitted bytes and TCP timeouts. This is a healthy control.
It cannot establish what Windows received at a stall.

Of 37 connections, 34 were local. The counters showed no upstream read
errors on login, gateway or media. Three connections on shared
addresses reset before delivering any reply.
Two had a different outer name and ECH, one a different name without
ECH. The pattern also occurred in [85](#x64-desktop-ready85). Keep all
three errors in the verdict. These observations cannot identify a
hidden name, application or request. At exit 31 TCP rows in TIME_WAIT
coexisted with verified adapter and route removal. Their presence alone
does not explain the [cleanup timeouts](#x64-desktop-matrix).

Both comparisons completed 27 public media transfers and four public
origin checks each. Both failed overall. Settings digests matched.
Wintun removal and post-exit checks passed. Test folders removed.
The temporary comparisons remain outside the source and installed build.
Local receipts in `continuity/` include `cold{88,89}.diff`, `compare-origins{88,89}.log`,
`gateway{88,89}.log`, `teardown{88,89}.log`, `socket89.log` and `matrix87-89.json`.

**90, private comparison with the existing 16-byte framing option.**
SHA-256 `9ee0b610ce84a3dd5ddcf90231dbc8443aa3660638acb9bb7f6d2018e945570f`.
CONNECTED 02:31:44, CLOSED 02:32:26 without READY. The fixed gateway
stopped between complete records at 15,789 bytes. At +1,310 ms Windows
reported 16,213 inbound bytes, 4,133 reordered bytes and no unacknowledged
write. At +42,746 ms the last sample still showed 16,213 inbound bytes,
zero queued, 139 outstanding, 834 retransmitted and one TCP timeout.
Winsock ended the read with reset 10054. This rules out a relay waiting
to drain a nonempty socket at that sample. It does not locate the loss
or show whether the 424-byte difference could have been read in order.

All 27 public files and four origin checks completed. 36 TCP connections,
32 local, one gateway error and two resets on passthrough connections
with a different outer name and ECH. Two more passthrough connections
were unfinished. The adapter row persisted at the five-second deadline,
with routes and address gone. Post-check clear and settings unchanged.
Keep the failure. Receipts include `cold90.diff`, `compare-origins90.log`,
`socket90.log` and `matrix87-90.json`.

**91, same comparison with the socket retransmission setting.**
SHA-256 `b50b5ab7f56e3dc063691efd16f7c84a5b80b9ff4e39df437446d66f24df5aca`.
The isolated comparison retained 90's framing and used the existing
four-second Windows media TCP_MAXRT value for the fixed gateway only.
Readback matched. CONNECTED 02:37:29, CLOSED 02:37:56. No READY.
At +830 ms the gateway had received 21,354 bytes. At +28,048 ms the
read ended with reset 10054 after exactly that many bytes, all complete.
Zero queued, none reordered, 139 outstanding, 556 retransmitted, one
TCP timeout. A later unacknowledged write and an earlier lack of inbound
progress are different observations. The socket setting did not restore
progress. Leave the default alone.

All 31 connections were local, no Geph and one gateway error. The
27 media checks, both catalogs and both discovery checks passed.
Removal timed out on the interface row alone. Settings matched and
the subsequent independent check found nothing left. Receipts include
`cold91.diff`, `compare-origins91.log` and `matrix87-91.json`. Trials
88–91 used the earlier base, without the separate handoff fix below.

<a id="x64-media-handoff"></a>
## Windows · Media handoff after the original proof expires

A simulated clock reproduced a separate loss in the private session.
Select just before 26 seconds. The worker checks the same ticket just
before 36 seconds, then delivers the initial bytes and finishes cleanup.
The caller rejected the socket at 36 seconds, after successful delivery.
[SessionLink](../crates/slipstream-windows-adapter/src/bin/system/media_engine/native/session.rs)
now checks the same peer, site, uplink and live session at handoff.
Only the path that already delivered bytes can finish that handoff with
an older proof. A new delivery or a relay still awaiting its first write
must pass the original age check. The 90-second deadline remains absolute.
No ticket is renewed at handoff.

The regression failed before the change. All eight continuity tests
passed locally and on the physical Windows x64 PC. See `expiry-red.log`,
`expiry-green.log` and `proofpc91.log` under `continuity/`. This boundary
test does not attribute the earlier gateway errors to a media flow.

<a id="x64-gateway-concurrent"></a>
## Windows · Overlapping gateway replies and reset recovery, December 16

Two regressions reproduced before the change. An eligible gateway
with several DNS answers repeated the same mode after a reset at
21,683 bytes, although the reset cannot trigger a peer change. Two
clean 5,000-byte replies retired the active ticket, so a concurrent
failure could be discarded as stale. Neither explains the first
fixed-socket reset in [86b](#x64-desktop-86).

Three relay tests passed on the physical x64 PC. They cover clean
EOFs, an eligible partial timeout, and fresh client connections after
resets between or within records on both types of gateway socket.
The reset never authorized a new peer. Each subsequent test connection
used the next mode on the same listening port and the failure remained
counted. The replies came from a loopback fixture.

Three Wintun tests also passed on that PC. Virtual table snapshots
include a row disappearing at exactly 5,000 ms and one still present
at the final read, disappearing at 5,001 ms. Only the first passes.
Address cleanup still runs after a route error and the report retains
both errors if both fail. The cleanup deadline remains five seconds.
This tests classification and reporting, not the cause of a late row.

Local evidence under `continuity/` includes `red87.log`, `tests87.log`,
`wirepc87.log` and `removalpc87.log`.

**87, physical x64, no zapret.** SHA-256
`4cc275178c23026cfcc263b2aaf609f9c846b24e3245c406ed56f1a8df153e13`.
Timed the bounded trial to include the installed client's next normal
retry. Both client attempts used the adapter. CONNECTED 02:21:24,
CLOSED 02:21:30, CONNECTED 02:22:30, CLOSED 02:22:36. No READY.
Two fixed gateway failures, one noninitial write, no address changes.
This is the first physical observation of the changed mode in use on
a reconnect. **Both attempts failed.** The larger partial reply stopped
at 22,787 bytes with 21,363 complete. As in 80, the difference is 1,424
bytes. These counters alone cannot identify which endpoint stopped sending.

The 27 public media responses and four origin checks passed. Both
catalogs decoded to 136,481 bytes. Of 33 local connections two hit
gateway record deadlines. No Geph flows. Cleanup again reported a
pending adapter row only, index lookup 0. Independent checks found
no trial adapter, address, routes, driver stage, process or folder.
The settings digest matched. See `continuity/compare-origins87.log`,
`gateway87.log`, `presence87{,-2}.log`, `cleanup-origins87.log` and
`post87.log`. A local negative test also confirms that a reset by
the client leaves the ticket and upstream error counters unchanged.

<a id="x64-desktop-matrix"></a>
## Windows · Which part of Discord worked on the physical PC?

Ten trials reached the public checks. They made 270 verified media
transfers and 20 catalog requests using the same fixtures on different
builds. The installed client logged 12 CONNECTED events and one READY.
No run showed both READY and zero relay errors. The successful public
transfers do not establish that the desktop client rendered any file.

| Run | EXE SHA-256 prefix | Media | Catalogs | Fresh CDN / mirror | CONNECTED | READY or RESUMED | Relay errors | Disconnect to deletion (ms) | Removal confirmed by deadline |
|---|---|---|---|---|---|---|---|---|---|
| 77 | 4a7924d74 | 27 | 2 | 1 / 1 | 1 | 0 | 0 | 37 | yes |
| 78 | f8560bab3 | 27 | 2 | 1 / 1 | 2 | 0 | 1 | 22 | yes |
| 79 | 677cec507 | 27 | 2 | 1 / 1 | 1 | 0 | 1 | 30 | yes |
| 80 | 73da95df6 | 27 | 2 | 1 / 1 | 2 | 0 | 2 | 35 | no |
| 81 | c361bd766 | 27 | 2 | 1 / 1 | 1 | 0 | 1 | 49 | no |
| 82 | 563a20a0b | 27 | 2 | 1 / 1 | 1 | 0 | 1 | 46 | yes |
| 83 | 933f44aa5 | 27 | 2 | 1 / 1 | 1 | 0 | 1 | 36 | yes |
| 84 | 84ca563a6 | 27 | 2 | 1 / 1 | 1 | 0 | 1 | 46 | yes |
| 85 | ba4c625bf | 27 | 2 | 1 / 1 | 1 | 1 | 7 | 39 | yes |
| 86 | b61711ffe | busy | - | - | - | - | - | 30 | yes |
| 86b | b61711ffe | 27 | 2 | 2 / 1 | 1 | 0 | 1 | 30 | no |

The window for each row is the lifetime of the matching test adapter
in the Windows Kernel-PnP log on December 16, local time. Count client
events at second resolution from device start through deletion. No
requests or chat data were retained. Fresh counts refer to successful
requalification for the two media names. The [comparison in 84](#x64-gateway-reopen)
used a different default. [86](#x64-desktop-86) aborted before routing
was ready. These observations are not a success rate for a single build.

Windows logged device deletion 22–49 ms after profile disconnection.
For the three removal timeouts the intervals were 35, 49 and 30 ms.
The deletion event alone does not prove the interface table has
converged. Keep the table checks and post-exit verification separate.
In 86b CLOSED preceded profile disconnection by about 22 seconds.
The later cleanup timeout cannot explain that close.

Local comparison files in `continuity/` are `adapter-events77-86b.txt`,
`gateway-events77-86b.log` and `summary77-86b.md`. See also the
[readiness case](#x64-desktop-ready85) and the [reset case](#x64-desktop-86).

<a id="x64-desktop-86"></a>
## Windows · Reset after complete records, December 16

[Runtime e3e22b859](https://github.com/aiwaki/slipstream/actions/runs/49647455272)
on the physical x64 PC, executable SHA-256
`b61711ffed71d810f7ffb40d74de01312188ed6c3805b93e43db333f1f1d2ebc`.
No zapret. The external Geph processes were present and left untouched.
Wi-Fi remained the uplink. Slipstream recorded zero Geph connections.

**86.** A destination became busy after initial preflight. The final
idle check stopped the trial and cleanup succeeded. The next check
waited for natural idle without terminating any connections.

**86b failed.** The public gallery, both encodings of Wave and all
eight 471,047-byte APNG downloads passed. The two catalogs decoded
to 136,481 bytes each. Three discord.com opens matched the preferred
original peer. No login reset or upload error. This does not identify
the cause of the errors in [85](#x64-desktop-ready85).

Of 31 local Discord connections, one gateway read reset after 21,683
bytes, all at complete TLS record boundaries. No partial-record timer
expired. The installed client reported CONNECTED at 02:07:49, CLOSED
at 02:08:22 and no READY or RESUMED. There was no next gateway attempt
within the trial. No evidence of a retry on the physical gateway.

Adapter removal could not be confirmed within five seconds. The
adapter row was still present, with neither routes nor trial address.
Post-exit checks found no adapter, route, trial address, process,
driver staging or test folder. The settings digest matched. Keep
the timeout as a failure. The final-snapshot correction in 81 does
not eliminate this symptom.

**Independent local test on the same PC.** Five tests passed. One
now models the new reset at a complete 21,683-byte boundary as well
as the partial reset and deadline at 23,651 bytes. The server uses
synthetic records. Each fault remained recorded. A new connection
to the same port changed mode and received the complete test reply.
No real client payload, application request replay or new gateway probe.

See `continuity/compare-origins86{,b}.log`, `presence86b.log`,
`gateway86b.log`, `cleanup-origins86{,b}.log`, `post86b.log` and
`wirepc86.log` in the local test output.

<a id="x64-desktop-ready85"></a>
## Windows · Public media, Discord readiness and relay failures, December 16

**85.** Physical x64 without zapret, external relays or Geph. The
[private 90 s trial](DECISIONS.md#windows-discord-session) used
[commit d6e924a24](https://github.com/aiwaki/slipstream/actions/runs/49645677102),
executable SHA-256
`ba4c625bf8faf6531a40c4c812dbe82c6f315ff27cb868d1fbc0539e243b92ec`.
The test returned **1**. Do not treat a complete public download
or the client's READY event as a successful desktop session.

| Observation | Result |
|---|---|
| Public media via Windows curl | 17 gallery files, Wave in two encodings, eight full 471,047-byte APNG transfers. Digests matched. Both media hosts requalified on demand after the repeat at +40.025 s. |
| Public origins | Discovery, gateway root and two catalog loads completed. Both catalogs decoded to 136,481 bytes and contained Wave. |
| Installed Discord | CONNECTED 01:58:20, READY 01:58:21, READY_SUPPLEMENTAL 01:58:22, CLOSED 1006 at teardown 01:59:41. Twelve samples showed Discord TLS sockets on the trial adapter. No fixed-gateway failure or subsequent mode change. |
| Transport | 40 TCP flows, 37 local Discord, zero Geph. Eight discord.com opens, three preferred, none changed. Three upstream read resets after reply bytes on discord.com. No gateway or media upstream read errors. One upload failure with no host attribution. |
| Shared addresses | Three passthrough resets before any response, two with outer ECH and one with another name. Do not infer a hidden destination. |
| Cleanup | Wintun removed, original routes verified, settings digest unchanged. No remaining trial process, route, address or adapter. Staging directory removed. |

The seven errors remain in the verdict. Aggregate socket counts cannot
identify an HTTP resource, assign the resets to a specific process or
prove client rendering. The terms prompt was left untouched. No chat,
call or stream was used. The installed preview remains unchanged.

Across [77–78](#x64-discord-login-choice), [79–84](#x64-gateway-reopen)
and 85 the same public set completed 243 media transfers and 18 catalog
loads. These runs used different builds, including the diagnostic
comparison in 84. Only 77 reported zero relay errors and it did not
establish client readiness. In 80 and 81 independent cleanup was
confirmed only after exit. The fixed-peer retry has Windows loopback
evidence, but 85 never exercised it.

The 90 s trial now groups discord.com opens, read resets, interrupted
records and upload errors by the actual socket choice. A preconnected
socket takes precedence over the outer-ECH label. The other rows cover
an unranked original, an original matching the preference, a changed
peer and a fallback. The largest read reset and its complete byte
count come from the same connection. An outer ECH extension alone
does not establish the presence of a hidden destination. The rows
contain no peer identifiers, request data or process details. The
route decision and failure criteria are unchanged.

Local receipts under `continuity/` include `compare-origins85.log`,
`presence85.log`, `cleanup-origins85.log`, `media77-85.md` and `ci85.log`.

<a id="x64-gateway-reopen"></a>
## Windows · A new gateway open after a stalled reply, December 16

[Login preference CI](https://github.com/aiwaki/slipstream/actions/runs/49640071161)
passed. In [78](#x64-discord-login-choice), a failed gateway address
could be selected again on a fresh connection. The 90 s session now
checks for a confirmed demotion and only considers other members of
the same current gateway answer. The trial never opens a new application
connection on the client's behalf.

**79.** Without zapret or Geph, SHA-256
`677cec507f6e604bf6fe33d35257ebfe83272c7ea9ecd3f226ae006ffb1b3589`
verified 27 media files and four origin controls again. Both catalogs
decoded to 136,481 bytes, three login opens changed peer. One of 31
local connections failed. The gateway paused at 21,690 encrypted bytes
(20,266 complete) and the client logged CLOSED 1006 at 01:34:43.
No further gateway attempt before cleanup at 01:35:24. The next
connection started at 01:35:43. Zero changes and zero fallbacks.
The result remains a failure. Routes and settings matched, files
removed. Four targeted tests on Windows passed including a timed
loopback relay. See `continuity/compare-origins79.log`,
`gateway79.log` and `cleanup-origins79.log`.

**80.** [Windows CI fadb17763](https://github.com/aiwaki/slipstream/actions/runs/49641465073)
passed. Physical x64 SHA-256
`73da95df620fb2fa74eea84b682e192a987446634bc67b2bdac865bc559e1b7c`
delivered all 27 media checks and four origin controls. Both catalogs
decoded to 136,481 bytes. Login changed two of three peers. Two of
32 connections stalled mid-record on the gateway, at most 23,651 bytes
(22,227 complete). Discord logged CONNECTED at 01:37:14 and 01:38:20,
then CLOSED 1006 six seconds after each. Neither attempt reached READY
or RESUMED. Three gateway opens include the public control. No peer
change or fallback by Slipstream. This does not tell whether the
original address or connection eligibility changed.

Cleanup timed out with the adapter still visible, no routes or trial
address and a successful index lookup. At 01:39:04 a separate Windows
check found no matching adapter (including hidden ones), route, address
or process. Files removed and settings unchanged. Both failures count.
See continuity/compare-origins80.log, gateway80.log and cleanup-origins80.log.

**81.** The first run with aggregate gateway keep reasons, SHA-256
`c361bd7666c298213b5e0b72fd1d05ec9f4bdacc3c16a94c7ead1616a6c6e86c`,
again delivered 27 media files and all four origin controls on x64.
Two gateway opens, one with an outer ECH extension and one with
no active matching stall. Neither could change the peer. No pending
record deadline this time. One upstream read reset after reply bytes.
The installed client logged CONNECTED at 01:42:28, CLOSED 1006 at
01:43:05 and no READY or RESUMED. These aggregates cannot identify
the cause of the reset or retroactively classify 80. Wintun removal
was again unconfirmed with only the adapter row present. After exit
no adapter, routes, trial address or process remained. Settings
matched, files removed. See `continuity/compare-origins81.log`
and `cleanup-origins81.log`.

One independent timing defect was possible. A table snapshot starting
within the five-second cleanup window could finish after it and
incorrectly count as the last read. Check the budget before sampling
and take the last snapshot at or after expiry if still pending. Keep
all three absence checks. On the PC both cleanup tests and both
gateway regressions passed, including a simulated 60 s reconnect,
a refused alternative and a real loopback record timeout. See
`continuity/close81.log` and `gateway81.log`. A stale snapshot
has not been established as the cause of the two cleanup timeouts.

**82.** [Windows CI ecf8d9e94](https://github.com/aiwaki/slipstream/actions/runs/49643204981)
passed. Physical x64 SHA-256
`563a20a0bbacbfa2f86cdf9eb93fdfa24e7f23fc40555995f5c55a53a7b478b2`
confirmed Wintun removal and the original routes. All 27 media
checks, discovery, gateway root and both catalog requests passed.
One of 31 local connections failed. The same two keep reasons as
in 81 accompanied a gateway reset after reply data. CONNECTED at
01:45:37, CLOSED 1006 at 01:46:05. No READY. Five Windows loopback
UDP tests passed separately, covering saturation of a shared port,
queued discovery, a late reply and an oversized datagram. These are
not live calls. See `continuity/compare-origins82.log`, `udp82.log`
and `cleanup-origins82.log`.

**83.** The initial response could stop after 23,651 bytes while the
gateway peer was fixed. The first failure retained the same mode for
an address change that was unavailable. With a real loopback record
timeout followed by a simulated 60-second wait, the old selector
returned the same mode twice (`continuity/red83.log`). The correction
skips this allowance only on a fixed gateway after a confirmed record
timeout or a reset after reply bytes. On Windows, two independent TCP
connections to the same listening port verified the next mode on the
wire and a complete reply after each fault. No new address preference,
no retry inside the failing stream. The first failure still counted.
See `continuity/wirepc83.log`.

Physical x64 SHA-256
`933f44aa5a89eabe1f4f597217ff4ffefca0292b787a34fcc222636fc97f17e8`
verified the 27 media responses, discovery, root and both catalogs.
Login changed the peer on all three opens. The fixed gateway reported
one failure, a read reset after response data, and zero subsequent
noninitial writes. The installed client logged CONNECTED at 01:50:07
and CLOSED 1006 at 01:50:49. Its next connection at 01:51:49 came
after teardown at 01:51:28. No READY or RESUMED during capture.
Overall failure. Adapter and routes restored, settings digest
unchanged and trial files removed. See `continuity/compare-origins83.log`
and `cleanup-origins83.log`.

**84, separate comparison.** At [b949c17f3](https://github.com/aiwaki/slipstream/actions/runs/49644632486)
ordinary Windows CI passed. Its browser feature did not compile the
session-only recovery cases. Add the six scoped media-engine tests
to CI. The physical comparison used a separate build, SHA-256
`84ca563a63b9f722e74ca135a5bc30ab2ee2a3c56a473807198fbc91debe456c`,
starting only a fixed gateway in the next mode. No startup override
in the branch. One noninitial write confirmed. CONNECTED at 01:54:50,
then CLOSED 1006 at 01:55:49 after one upstream reset. No READY. This
does not qualify session recovery or support changing the default.
All 27 media and four origin checks passed. Wintun removed, routes
and settings restored. See `continuity/cold84.diff`,
`compare-origins84.log` and `cleanup-origins84.log`.

With one distinct gateway IPv4 address there is also no alternative.
Check the normalized set even for a visible name. The physical PC
returned five addresses in a separate lookup, so the single-address
case is a regression test and does not explain these runs. Record the
largest response size and its complete bytes on a gateway read reset
independently of the partial-record timer.

<a id="x64-discord-login-choice"></a>
## Windows · Discord catalog by address, December 16

**75.** [Same binary as 73](#x64-discord-catalog), new public catalog
control. The first preflight caught a busy destination before the
client checks. After natural idle, 75b verified discovery, gateway
and 23 media files. Windows curl timed out on the compressed catalog
after 6.01 s with 23,217 bytes received. The repeat and identity
requests never ran. One upstream login read reset after reply data.
That counter is aggregate and cannot identify the request. Wintun
removal was unconfirmed within its deadline. A subsequent independent
check found no Slipstream adapter including hidden ones, routes,
trial address or system process. The settings digest matched.
See `continuity/compare-origins75b.log` and `cleanup-origins75.log`.

**76.** Both Browser Preview controls in 74 logged a cold hint.
To separate that from Wintun, use an independent loopback relay
and a fresh Windows curl process per public discord.com IPv4 answer,
with the same ordinary login relay as 75b but no ranking or adapter.
Four of five transfers timed out inside TLS records after about 3.2 s
and returned 90,517–90,595 decoded bytes. One returned all 136,481
bytes with the Wave entry in 313 ms. These are decoded counts, not
the compressed transfer count from curl in 75b. One sample per
address cannot establish a permanent winner. Receipt in
`continuity/catalog76-pair.log`.

**77.** The first 90 s trial with the Browser Preview login selection
used SHA-256 `4a7924d7424a0847f6972035f867db30aa41ff210ce7543bfd13567b08fd8d5a`.
On the physical PC without zapret or Geph all 27 media downloads
and four application controls passed. The catalog took 333 ms
compressed (34,301 bytes) and 383 ms identity (136,481 bytes).
Both decoded to 136,481 bytes including the Wave entry. The repeat
started at +40,010 ms. Both sites obtained fresh proofs. All 31
connections were local, no relay errors, one task cancelled at teardown.
All three preferences matched the original. This verifies completion,
not a switch. Discord logged CONNECTED at 01:26:07 and CLOSED 1006 at
01:26:55 during teardown. No READY observed. Routes and settings
restored, files removed. Five focused tests on Windows also passed.
See `continuity/compare-origins77.log`, `stack77.log` and
`cleanup-origins77.log`.

**78.** A competing connection could revoke the login hint during
the second DNS lookup. Recheck the current preference without mutating
the order. Keep a renewed hint only for the same peer, and restore the
original choice when it has moved, expired or been revoked.

Tested SHA-256 `f8560bab336fd4b11a601e85bdcf0f5d6e9e2a399153de2d9a0e45327c0a407a`.
On the physical x64 PC without zapret or Geph, three of three login
opens actually changed peer. Zero TCP fallbacks. All 27 files passed,
both catalog responses contained Wave in 136,481 decoded bytes
(358 and 371 ms), and both media sites refreshed at +40,016 ms.
No login or media read errors. This demonstrates a real switch
and full responses in one run, not a universal guarantee.

**Overall failure.** One of 32 local connections hit a partial gateway
record deadline at 23,651 bytes (22,227 complete). The installed app
logged CONNECTED at 01:27:56, CLOSED 1006 at 01:28:02, then CONNECTED
at 01:29:02 and CLOSED 1006 at teardown at 01:29:05. The gateway
kept its original peer. No READY observed. Adapter removed, original
routes confirmed, settings digest unchanged and test directory removed.
See `continuity/compare-origins78.log`, `cleanup-origins78.log`,
`ordinary78.log` and `tests78.log`.

<a id="x64-discord-catalog"></a>
## Windows · Discord catalog and installed client, December 16

[Windows CI 978527017](https://github.com/aiwaki/slipstream/actions/runs/49635947892)
passed 165 system tests and 112 browser tests (14 ignored) and both
driver cleanup checks. Two local tests covered the additional read
counters under the internal feature. The physical x64 binary SHA-256
was `181d3a810823b9e0ea3b1d52caeb027db44c8385150d561543368c1d058a0120`.

**73.** Initial preflight refused busy destinations without activating
the adapter. A separate read-only wait observed all four sets idle after
123 seconds. A new preflight passed. Between 01:10:45 and 01:12:24
local, all 27 media files and two origin controls passed. Both media
hosts renewed their proofs and the repeat began at +40,017 ms.
The installed client reported READY and READY_SUPPLEMENTAL at 01:10:59.
Samples from 01:11:06 through 01:12:09 found a Discord socket on each
of the gateway and CDN address sets via the trial adapter. Address
membership cannot identify a requested file. CLOSED 1006 at 01:12:22
coincided with teardown.

**Overall failure.** Three `discord.com` reads reset after response
bytes. The gateway and media counters recorded no read errors. There
was also one upload error and two unmatched outer ECH resets before a
reply. No requests or client data were recorded. No attribution of those
two connections, the upload or any request path to the client. Verified
restoration and removed the files. See `continuity/compare-origins73.log`,
`compare-origins73b.log` and `cleanup-origins73.log`.

**74.** To isolate the origin from the image CDN, request the public
[sticker catalog](https://discord.com/api/v10/sticker-packs). Windows
curl without the test relay timed out before HTTP in 6 s. With two
independent loopback relays, the compressed and default requests each
parsed 136,481 bytes and found the Wave sticker in the returned packs.
They received 39,902 and 142,772 encrypted bytes, respectively. A fresh
headless browser profile also rendered the public Discord login form on
its first attempt (7,559,833 relay bytes). Both checks ran without
Wintun or Geph. Neither identifies a failing request in the installed
client. See `continuity/catalog74-pair.log` and `login74-pair.log`.

<a id="x64-discord-reconnect"></a>
## Windows · Discord gateway and shared-address errors, December 16

[Windows CI for 0002fe28f](https://github.com/aiwaki/slipstream/actions/runs/49634688572)
passed 165 system and 112 browser tests (14 ignored), including both
timestamp cases, the delayed gateway response and driver cleanup. On
the physical PC, 19 focused tests passed including both time checks
and UDP discovery, receive-only, oversized reply and queue pressure
tests. These use local sockets. They do not establish voice or video.
Receipt in `continuity/stack72.log`.

Run 72, 01:04:03–01:05:42 local. The binary SHA-256 was
`51a2a1965a4292709ce7e43ae8cd52fb6e2ef5ae64abec3f464d4e3c471887f0`.
All 27 files and two public controls passed, with four APNGs at
+40,013 ms. The session refreshed two CDN and one mirror proofs.
The installed client reported CONNECTED, READY and READY_SUPPLEMENTAL
at 01:04:56. Five Discord TLS connections used the trial interface
at 01:05:02, :09 and :16. The client closed with 1006 at 01:05:41
during teardown. No gateway record timeout. Those events do not
prove which files were rendered.

**Overall failure.** Of 35 connections, 32 were classified as Discord.
One of the ordinary TLS relays failed during a server read. The existing
counters cannot identify that origin. Two more connections with other
names (one with outer ECH) reset before a reply, and one outer ECH
copy was still in progress at teardown. A shared IP does not identify
their destinations. Preserve failure accounting and report upstream
read counts separately for login, gateway and media. Never classify
a passthrough reset as a confirmed Discord asset failure. The original
routes and settings were checked and the scratch directory removed.
Receipts in `continuity/compare-origins72.log` and
`continuity/cleanup-origins72.log`.

<a id="x64-discord-continuity"></a>
## Windows · Discord session across a proof refresh, December 16

Physical x64 run 71, 00:58:26–01:00:06 Asia/Yekaterinburg. The internal
binary SHA-256 was `4b0b8f113027a8f7719d9ac13b568e912c28e8dbe5aeb669f8aa97788adfa4ba`.
Selection took 5,952 ms. Both public origin controls and all 27 media
downloads passed, including 17 simultaneous files and four more APNGs
at +40,008 ms. Both media hosts needed and obtained a new proof. No
zapret or Geph. All 20 routes were restored and the scratch folder
removed. See `compare-origins71.log` and `cleanup-origins71.log` in the
adapter's `target/dist/system-preview/media018/engine-native/continuity`.

**Overall failure.** The installed client connected at 00:59:20 and
closed with code 1006 at 00:59:24, well before teardown. The only relay
failure was a gateway timer inside a TLS record. Of 20,183 bytes delivered,
18,759 ended at a record boundary. The relay waited three seconds on the
next read. This identifies where the relay gave up. It does not identify
the source or duration of the interruption. No client payload was collected.

A synthetic test with those byte counts and a 3.5 s pause reproduced the
failure in 3.01 s. The change gives this exact gateway the existing
five-second progress window. Test permanent silence and a complete idle
record alongside the delayed tail. A later successful client connection
alone cannot prove that the original stall would have ended within 5 s.

[Windows CI for d7c2a72e3](https://github.com/aiwaki/slipstream/actions/runs/49633638730)
failed two clock assertions before lifecycle checks. On Windows the
duration calculation accepted a timestamp 1 ns ahead. Check ordering
directly for both startup and refresh. Keep the 1 ns test cases.

<a id="x64-shared-origin"></a>
## Windows · Different names sharing active addresses, December 16

Run 70 on the physical PC, 00:49:37–00:50:13 local. Internal x64 binary
SHA-256 `e0fbf5c273459dee78eb4d400a77f023b9ad21fde3632231708dff8ccd900f66`.
The new preflight completed in one check (2 ms). Selection took 5,508 ms.
The separate unit test covers a busy first result, errors and expiry.
The setup does not close any existing desktop connections.

Windows curl requested two public roots before and during the adapter
window using ordinary DNS with no redirects or pinned addresses. Each
actual peer was in the current set of a different routed name.

| Request | Shared with | Before | Through the adapter |
|---|---|---|---|
| `discordapp.com/` | `cdn.discordapp.com` | 301, 0 bytes | 301, 0 bytes, 229 ms |
| `discord.gg/` | `gateway.discord.gg` | 301, 0 bytes | 301, 0 bytes, 218 ms |

Both controls used source 192.0.2.1. The relay counted two other names
with traffic both ways, neither credited to Discord media or application
origins. No unfinished or failed forwarding. Of 26 connections, 22
matched media, one login and one gateway. No relay errors or Geph.
All [23 media and two origin checks](#x64-discord-application) passed.
These two names belong to Discord too. This result establishes separation
by name on real shared addresses, without evidence about other tenants or
the signed-in UI. Original routes and settings verified. Scratch directory
removed. See `compare-origins70.log` and `cleanup-origins70.log` alongside
the previous receipts.

The earlier trial error counter saw only outer connection failures.
An incomplete TLS record could fail inside the session while the outer
task returned normally. The trial now counts each reported failure once
even during the final drain. Loopback tests cover partial EOF, a timeout,
unused connections and successful transfers before a failure.

A separate discovery regression involved an oversized UDP reply.
[Winsock recv](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-recv)
reports a truncated datagram with WSAEMSGSIZE. The receiver dropped that
reply but left the flow eligible for rebinding. A loopback test sends
a reply 27 bytes over the limit, waits for a client retry at 1,050 ms
and requires an unchanged source port, one dropped datagram and a
complete second reply. This test does not establish the cause of a
Discord call failure.

<a id="x64-discord-application"></a>
## Windows · Discord origins and media in one adapter lifetime, December 16

On the same physical x64 PC without zapret, the [combined
trial](DECISIONS.md#windows-discord-application-trial) used 20 IPv4
addresses, including ten media addresses. Each media address selected
Flight independently. Windows curl verified both Wave responses (173,015
bytes decoded), four 471,047-byte APNGs, the gateway discovery response
and the expected 404 from the public gateway root. The last request does
not test a WebSocket. Local times below use Asia/Yekaterinburg.

| Run | Selection | Exact media / login / gateway connections | Installed client |
|---|---:|---:|---|
| 67 | 5,588 ms | 6 / 1 / 2 | Connected at 00:37:45, closed 1006 at 00:37:49 before teardown. No READY. |
| 68 | 5,540 ms | 7 / 2 / 2 | Connected at 00:40:20, READY and READY_SUPPLEMENTAL at :21. A terms update covered Friends. Closed 1006 at :38 during teardown. |
| 69 | 5,731 ms | 22 / 2 / 2 | Connected at 00:43:03, requested RESUME, closed 1006 at :18 during teardown. No confirmation of resumption observed. |

Run 69 added 17 parallel public files. All returned HTTP 200 from the
adapter with the expected type, size and digest. Individual files may
share a connection. The first start refused busy destinations before
routing. Once all four sets were idle, a fresh check passed. Neither
the checks nor the counters identify which process received a file.
Across completed runs, zero Geph connections or relay errors, original
routes restored and scratch files removed. Runs 68 and 69 reported zero
partial-record deadlines at the gateway. Run 67 lacked this counter.
An earlier close cannot be attributed to the timer from these results.
No interaction with the terms prompt. In-channel rendering, voice and
streams remain open. The regular build still has the [earlier
limitation](#x64-login-open).

Local receipts in the adapter's
`target/dist/system-preview/media018/engine-native/continuity/` include
`compare-origins67.log`, `compare-origins68.log`, `compare-origins69.log`
(busy), `compare-origins69-idle.log` and corresponding cleanup logs.
Run 67 SHA-256 `905150a3814abe1aa30f7939eb56aa08b41e8530ef5fea1bb1d0e262512ff8dc`.
Runs 68–69 SHA-256 `0fff296bef49f9a67a944d9b20a72387e1c54377139a9c112e9e0f1b15209c74`.

<a id="x64-login-open"></a>
## Windows · A failed open retained the login address, December 16

In a loopback test a refused connection left the previously sampled
`discord.com` address first on the next request, even after another
address connected. The sample lacked an ID, only asset hosts exposed a
revocable preference and System Preview skipped the failure callback if
the chosen origin differed from the original destination. Both new tests
failed before the change. They pass with the same preference sequence for
the initial sample and subsequent progress, and a prepared socket on both
system paths. A stale refusal on the same address leaves later progress
intact. The tests cover address order before TLS. They cannot establish why
the desktop client stalled in trial 62.

Trial 63 used the regular x64 build after the preference fix. At 00:15
the installed Discord client was still loading. Its gateway reported
CONNECTED at 00:15:34, then CLOSED 1006 at 00:16:07 without an intervening
READY. The adapter was removed at 00:16:21. There was a READY at 00:05:53
during trial 62, followed by CLOSED 1006 at 00:06:04. Neither the code
nor the timing alone identifies which side closed the socket. A local
stack test kept both directions working after 34 simulated seconds.
The relay between complete records has a 300-second idle budget.

In parallel, two public Windows curl requests each to `discord.com/login`
and `discord.com/api/v10/gateway` failed before HTTP. The repeat took
5.10–5.12 seconds. The gateway root returned HTTP 404 and an avatar
returned HTTP 200. Original routes and settings were verified. Trial 64
passed four native regressions. A fresh Browser Preview received over
6 MB in total but the login form assertion failed.

Trial 65 compared header schedules through a loopback relay with
Windows curl, two current public IPv4 answers and independent TLS
connections. Requests used only the public gateway discovery document.
The first flight was 468 bytes after framing on every request.

| Address | First request | Second request |
|---|---|---|
| A | Default, curl 35 after 5,097 ms | Paced, correct gateway URL in 448 ms |
| B | Paced, correct gateway URL in 295 ms | Default, curl 35 after 5,081 ms |

Trial 66 ran the normal x64 System Preview for 90 seconds without
zapret, Geph traffic or the experimental media engine. The binary SHA-256
was `68dd1e2a9ab116b62035a3666a6f7ce8b698d878243269e9d5067ea7bc26852e`.
Both requests to each origin path now returned HTTP 200. Discovery
returned 35 bytes and login returned 66,632. Repeats took 346 and
370 ms respectively. The avatar delivered all 1,268 bytes. The APNG
still failed on both hosts despite HTTP 200. Windows curl exited 56 at
24,447 bytes on CDN and 23,608 on the mirror, both short of 471,047.
Neither digest matched. The ordinary relay counted two record timeouts.

The installed client reported CONNECTED at 00:27:40, READY and
READY_SUPPLEMENTAL at 00:27:41, then CLOSED 1006 at 00:28:27 when the
trial ended. READY also occurred in trial 62. It cannot be attributed
solely to the new timing. At 00:29, after teardown, the remote desktop
showed the Discord terms update with a loading indicator over Friends.
No interaction with this dialog or chats. No in-trial rendering claim.
Routes and settings were verified and the test folder removed.

Local evidence in `continuity` includes `compare-system63.log`,
`recheck-system63.log`, `login64-render.log`, `login65-pair.log` and
`{public,recheck,asset,compare,cleanup}-system66.log`.

<a id="x64-physical-reboot"></a>
## Windows · After reboot, physical x64 and a hosted control, December 16

On the physical PC at 00:00–00:03, the [same two executables](#x64-media-late-owner)
selected Flight on five addresses per site in each trial. The local
evidence is in `continuity/compare-edge{59,60,61}.log`, with corresponding
cleanup receipts. No zapret service, winws process or previous test driver.
The external Geph manager was left alone. Wi-Fi was the only active
uplink. Slipstream reported zero Geph connections.

| Client | Result | Owner |
|---|---|---|
| 59, Windows curl | Wave compressed and identity, two APNGs per site, six matching digests | 6 exact, selection 5.494 s |
| 60, ordinary Edge, two profiles | CDN 0/32, mirror 14/26 including both full animations | 14 exact, 14 unmatched outer ECH still unfinished, selection 6.017 s |
| 61, Browser Preview, two profiles six seconds apart | 58/58, four complete APNGs with all frames | 28 exact, no unmatched or failed connections, selection 6.146 s |

[Hosted 80bcf109d](https://github.com/aiwaki/slipstream/actions/runs/49621447365)
selected Relay on every address. Both ordinary Edge profiles rendered
all 58 images. Four animations passed both hashes. Fourteen connections
with unmatched outer ECH completed in both directions. Only 11 connections
matched the expected names. Exact CDN delivery was zero, so the owner
correctly failed the trial. Neither this run nor trial 60 identifies the
inner names. A zero error count in trial 60 includes unfinished copies.
The separate direct fixture failed before opening Edge because PowerShell
extracted a function body without its parameter list. Offline mock results
did not cover this binding. Both machines restored the original routes.

[Hosted 1aa901482](https://github.com/aiwaki/slipstream/actions/runs/49623218995)
preserved the PowerShell parameters. Direct Edge decoded three avatars and
verified the APNG and Wave digests. With one current address pinned for
each site in two disposable profiles, Edge decoded 58/58 images, including
four complete 25-frame animations with matching hashes. All ten addresses
selected Relay. The adapter reported 26 exact connections, no unmatched
outer ECH and verified route cleanup. This control uses different browser
settings and a different uplink from trial 60.

In the regular 90-second system trial (62, 00:04–00:06), the installed
Discord client advanced from its update check to the loading screen.
The previous report of a home screen and terms prompt was unverified
and is withdrawn. No channel interaction. The public gateway discovery URL on
discord.com failed TLS after 5.1 s in Windows curl through the adapter.
The CDN avatar returned 200 and 1,268 bytes. The owner counted 18 local
Discord connections including controls and zero Geph. It reported one
partial-record timeout and three other timeouts across all traffic. These
are aggregate counters. No attribution to a specific request or process.
All four physical trials verified original routes and the same settings
digest for the SSH test user and removed the temporary bundles.

At 00:09 Windows App showed the Discord loading screen with a tip about
image descriptions. At 00:10 no Slipstream trial adapter was active.
Windows curl connected over TCP in 62–85 ms to the public gateway
discovery URL, login page, gateway root and CDN avatar. Each hit the
six-second connection deadline with no completed TLS handshake or HTTP
response. These independent requests cannot identify the app's stalled
connection.

<a id="x64-hosted-pair"></a>
## Windows · Public Discord controls on a second uplink, December 15

[Windows x64, 1cba84380](https://github.com/aiwaki/slipstream/actions/runs/49619629121)
chose Relay on all ten addresses in 1,097 ms. Windows curl verified both
Wave encodings (173,015 bytes after decoding) and two 471,047-byte
responses per site. Six connections used Wintun, all classified as local
Discord. Zero Geph connections or relay errors. The owner exited and
verified restoration of the original routes. This only covers that uplink.

A one-bit change at offset 235,523 of the APNG kept the size, dimensions
and SHA-256 of all 25 decoded alpha planes in a local Chrome test. The
file hash changed. The ordinary Edge smoke check now requires both
hashes on the same response, plus a separate Wave digest. Its offline
cases include a poster-only result and the changed file digest.

<a id="x64-media-late-owner"></a>
## Windows · Concurrent downloads and client resets, December 15

Three loopback connections reproduced a missed notification in the ordinary
relay. A and B delivered over 256 KiB apiece. B held the address preference.
C ended inside a record and advanced the host ticket. A delivered another
record while B was still preferred. B then ended inside a record too. A
kept delivering data, but its next complete record failed to restore the
preference (see `three-way-red.log`).

A release by the previous ticket's owner now wakes other live downloads
independently of a strategy switch. A partial record cannot restore a hint.
Tests on both media names cover ownership before and after the first failure,
the one-ticket limit, expiry and failed peers. No second request is issued.

[Windows x64 at 667f01d41](https://github.com/aiwaki/slipstream/actions/runs/49616771705)
passed 103 browser and 150 system tests, 14 ignored, plus both cleanup
checks. A further local test moved A's first 256 KiB crossing between
the failures of C and B. B still held the slot, so A never had an ID.
Requiring an earlier ID silently disqualified A after B failed. The relay
now checks the complete byte count before the next record, retaining the
same vacancy and ticket checks. See `late-threshold-red.log` and
`late-threshold-green.log`. Both arrival orders passed locally.

A separate test reproduced an extra retry when a client reset after 16 full
16 KiB records. A reset without upstream EOF no longer renews the retry or
expiry. A confirmed upstream failure still takes precedence. Browser Preview
passed 96 tests locally (4 ignored), the system suite passed 144, and both
x64 system feature sets passed Clippy. See `three-way-browser.log` and
`build56.log` in the same directory as the [Wave tests](#x64-wave-relay).
[Windows x64 at c4a03b38b](https://github.com/aiwaki/slipstream/actions/runs/49617649823)
passed 104 browser and 150 system tests (14 ignored). The log confirms the
late threshold test and cleanup on both exit and termination. Five concurrent
local regression tests ran 12 times with all 60 passing. The log names are
`ci-49617649823.log` and `handoff-stress-1.log` through `handoff-stress-12.log`.
These tests exercise local learning. They do not establish the cause of the
earlier physical truncations or the stock Edge result.

Local x64 builds for the next physical checks in `continuity/app59`
use system SHA-256
`d5f063b1e301334e17fd128f6c867b8cf6f62511c68b88b7eb6937f53a295280`
and Browser Preview test SHA-256
`e3c6fb8d0d8d2bb3085c32df1cf4451c6d61a2d009fbf6641776051e2630b879`.
Staged checks 59, 60 and 61 cover native curl, ordinary Edge and two
clean Browser Preview profiles. None ran on the PC after its reboot.

<a id="x64-wave-relay"></a>
## Windows x64 · Native Wave animation and explicit Relay selection, December 15

SSH 52 at 03:40 used the [same system executable](#x64-forward-outcomes)
on the physical x64 PC, no zapret, no Geph and ordinary Windows resolution.
All ten independent checks chose Flight in 5.083 s total, then 135 ms idle.
Windows curl received public Wave sticker 749054660769218631 over Wintun.
Both HTTP 200 responses decoded to the same 173,015 bytes and SHA-256
`de893a35a69a958d7b16e0fcd253001bcfab8f9e81bcf8559181b63be1a909d8`.
The compressed body took 19,035 bytes on the wire, identity took 173,015.
Both parsed animations contained two layers with frame bounds 0 and 120.
Two subsequent pairs of APNGs passed the 471,047-byte digest on each site.
Six exact local connections, no relay errors. Restored routes, verified
unchanged settings and removed the scratch folder. See `compare-edge52.log`
and `cleanup-edge52.log`. The stricter permanent curl test pins this digest.
This trial predates the changes below. It did not exercise Discord Desktop.

A regression test showed that the trial lookup returned the same empty
value for a proven ordinary connection and an untested endpoint. Subsequent
connections on the former could read the general host's framing history.
The selector now distinguishes Relay, a specific alternative and missing
evidence. Both the probe and verified ordinary transfer use the same
fresh framing in isolation. The test log is `relay-selection-red.log`.

A separate loopback test lost all 40,960 final upload bytes when the remote
closed first, the local pipe filled and the reader waited past TIME-WAIT.
The original socket could expire before the relay's 30-second flush limit.
The relay now drains the unread part of the TCP ring on the same connection,
under that same limit. The test verifies byte order and EOF. See
`timewait-red.log` and `timewait-green.log`. This was an upload test and
does not explain the earlier unmatched ECH failures in Edge.

[Native public control](https://github.com/aiwaki/slipstream/actions/runs/49613978350)
on Windows x64 at 4dd1968b6 measured Relay in 149 ms, selected it in
166 ms total and waited 131 ms for idle. Both Wintun transfers verified
by SHA-256 (471,047 bytes in 531 ms and 1,268 bytes in 235 ms). Two
local connections, zero Geph, timeouts, partial EOF or relay errors.
The adapter was removed and the original routes verified.

The first offline PowerShell check extracted the function body without
its parameter list. Moving the parameters into the body fixed that test
and adding an assertion prevents a repeat. Only the two test scripts
changed in d77a29f1c. [Native lifecycle](https://github.com/aiwaki/slipstream/actions/runs/49614142133)
then passed the helper assertions, 150 system tests, 99 browser tests
(14 ignored) and both normal and forced driver cleanup. The browser
loopback test exercised a previously failed peer, a complete ordinary
transfer and a truncated one. The sibling kept its learned mode through
both. This does not establish physical-PC delivery for the new build.

<a id="x64-forward-outcomes"></a>
## Windows x64 · Delivery and ordinary forwarding, December 15

[3992dc5d6](https://github.com/aiwaki/slipstream/actions/runs/49409540060)
passed 147 Windows system tests, 97 browser tests (14 skipped) and both
driver cleanups. In the [independent public trial](https://github.com/aiwaki/slipstream/actions/runs/49409663170)
on hosted Windows, the ordinary Relay response passed in 148 ms, selection
took 160 ms, idle 132 ms. Both original files passed with matching SHA-256
through Wintun, 551 ms and 218 ms, zero Geph or relay errors. Restored routes.

The system executable built locally for physical Windows x64 had SHA-256
`6821fcb5de044a293360767186a423ef96f9b7598c11a103aac184aa854345a7`.
In SSH run 50, each of ten addresses selected Flight independently in
5.438 s total plus 128 ms waiting for idle. Two separate fresh Edge
profiles using Browser Preview loaded 29/29 each after readiness (1.87 s,
six seconds idle, 1.66 s). Both sticker hashes and 25 decoded frames per
file passed in each profile. Both sides counted 28 exact local connections
and zero Geph. The owner reported no relay errors. No extra connections
appeared, so the ten unknown connections in run 48 remain unexplained.
That earlier strict failure still stands. See `compare-edge50.log` and
`cleanup-edge50.log`.

SSH 51 used the identical binary in stock Edge, two fresh profiles, no
Browser Preview or address override. All ten probes selected Flight.
The CDN failed 0/32. Both mirror APNGs passed their hashes and 25 frames,
but only one profile loaded the twelve thumbnails (14/26 total). Of 28
TCP connections, 14 were exact. The other 14 had unmatched outer ECH
names. The new counters placed all 14 relay errors on that ordinary
forwarding path. No unclassified connections. This identifies the
failing branch without attributing individual assets or guessing hidden
names. UDP counters alone do not explain the second thumbnail failure.
Both runs verified original routes and unchanged settings, removed the
scratch folder and left no driver stages. See `compare-edge51.log` and
`cleanup-edge51.log`. No signed-in client was exercised.

<a id="x64-desktop-ownership"></a>
## Windows x64 · Shared destination, December 15

A policy mismatch could count as an exact match in the diagnostics even
though the relay forwarded it unchanged. The trial now parses the outer
name once for desktop admission. It credits only the verified endpoint
whose name matches the approved local policy. Unknown or unrelated
connections retain the original socket and never receive delivery credit.

The [loopback test](../crates/slipstream-windows-adapter/src/bin/system/tls/desktop_tests.rs)
uses the same admission and ordinary forwarding functions as the gateway.
Five clients share one listening socket. Only the two matching sites get
their own response bytes counted. A delayed unrelated name, a connection
without an approved policy and a mirror outside its own address set all
round-trip unchanged after a client FIN. The delayed client reuses its
open connection. This checks local forwarding, not a naturally shared
public address or a signed-in client.

[fbff72e90](https://github.com/aiwaki/slipstream/actions/runs/49408224290)
passed 146 native system tests, 97 browser tests and both driver cleanup
cases. The physical x64 system binary in both runs had SHA-256
`92e5c12c65ae608bab623eb2ffd7e074e4dcd3c51a532fe6ebb7a0f359a72f06`.

- SSH 48. Both Browser Preview galleries verified 29/29 (1.95 and 1.96 s)
  but the strict ownership check failed. The system observed 38 TCP
  connections, including 28 exact matches, 10 unknown and no relay
  errors. The two gallery processes accounted for 14 exact connections
  each. No evidence that the extra connections were empty.
- SSH 49. Stock Edge, ordinary DNS, two cold profiles. The CDN failed
  0/32 and the mirror passed 26/26. TLS showed 14 exact, 14 other outer
  ECH, zero unknown and 14 relay errors. No conclusion about hidden
  names or which service originated any individual connection.

Both verified original routes, unchanged settings and folder removal.
See `compare-edge48.log` and `compare-edge49.log`. To separate the two
outcomes, count completed copies for each non-admitted category by
direction, failed copies and unfinished tasks. Only two clean EOFs
with zero bytes both ways count as empty. Retain the strict equal-count
check. Do not collect addresses, client data or names for these counters.

<a id="x64-proof-order"></a>
## Windows x64 · Order by verified response time, December 15

A completed fallback could wait behind resource cleanup while a sibling
finished an ordinary response. Recording whichever reported last made
two alternative wins appear consecutive despite a newer ordinary win
between them. A controlled two-worker test reproduced the wrong choice.
Order by verified completion time, ignore an older duplicate for a peer
and keep the exact site and address on each result. The test now passes.
No change to the set of strategies or to the sites admitted.

An extra local check took the ranking implementation from the checked-out
Rust source. For each of the 9,840 possible sequences of one to eight
ordinary, Flight and Original wins, it compared the first alternative and
ordinary head start with an independent calculation. Three duration vectors
and three completion-report orders produced 88,560 passing cases. A stale
duplicate and a second site sharing each address were included. This
exercises the ordering logic only. Local evidence `rank_matrix.rs` and
`rank_matrix.log` in the internal engine build directory.

An idle check could also wait up to 12 seconds regardless of time spent
selecting. The 36-second proof must cover all 26 seconds of a trial.
Limit each wait to the time still available, check immediately after a
successful table read and check before printing preferred peers. A result
aged exactly ten seconds is expired. 140 local tests passed, including
the busy, expiry, out-of-order and late duplicate cases.

[e3303092b](https://github.com/aiwaki/slipstream/actions/runs/49406954200)
passed 146 native system tests, 97 browser tests and both driver cleanup
cases. Physical PC run 47 used system SHA-256
`7fcf63a546b741d0798b0031530e1c3994a62c9e6dbda4c6037e12b2fb598dcc`.
Flight won all ten independent checks (5.956 s total, idle 129 ms).
Two fresh Browser Preview galleries six seconds apart passed 29/29
each (1.77 s and 1.86 s after readiness). All 28 exact connections were
local. No zapret, Geph or relay errors. Original routes verified,
settings digest unchanged, test folder removed. See `compare-edge47.log`
and `cleanup-edge47.log`.

<a id="x64-selector-networks"></a>
## Windows x64 · Same source on two networks, December 15

One public sticker trial per machine, using the same Rust sources and
independent builds. No preference or address supplied by the operator.

| Windows x64 | Strategy | Selection | Idle | Sticker | Avatar |
|---|---|---:|---:|---:|---:|
| Physical PC, SSH 46 | Flight | 1,065 ms | 128 ms | 537 ms | 227 ms |
| [Hosted Windows, cfda96a07](https://github.com/aiwaki/slipstream/actions/runs/49405569136) | Relay | 225 ms | 135 ms | 608 ms | 234 ms |

Each selected path delivered the expected 471,047 and 1,268 bytes with
matching SHA-256 through Wintun. Both runs reported two local connections,
zero Geph and zero relay errors, then verified the original routes. On the
PC the settings digest matched and the test folder was removed. See
`compare-single46.log` and `cleanup-single46.log`. This demonstrates
different choices at startup. Neither test changed networks mid-session.

<a id="x64-preview-repeat"></a>
## Windows x64 · Preserve selection age and repeat a cold load, December 15

A winning ordinary response could wait behind driver cleanup and
receive a new timestamp afterward. The ordinary-only path also lost
its deadline with the unused driver lease. Each sample now carries
its completion instant through selection. Both branches check the
[full window](DECISIONS.md#windows-flight-trial) before routing.

[802713d84](https://github.com/aiwaki/slipstream/actions/runs/49404540627)
passed 143 system and 97 browser tests, including the late ordinary win,
stale alternative, offline repeat checks and both driver cleanups.
The separate SSH run 45 at 03:09 used these local SHA-256 values

- System x64 `1f405ccf4d68ea4a2a6654f1aa4110d936af58ccf7957f96309c5fdad2b3e41e`
- Browser test x64 `c6d1ae724f1d4d8c801b3b2e56da9ab4c57ea40926f9c2ebd39cf052bc48fc9a`

The two media sites returned five addresses each, with no overlap.
Each peer verified Flight independently. Selection took 6.258 s and
the idle check 130 ms. In one 26-second window two fresh profiles
six seconds apart loaded 29/29 each after readiness (1.87 s and
2.17 s). All four file hashes and 25 frame alpha planes per animation
matched. The owner counted 28 exact local connections and no Geph or
relay errors. CDN delivery was 1,176,459 encrypted bytes, mirror
1,161,709. No zapret. Original routes verified, settings digest unchanged,
test folder removed. See `compare-edge45.log` and `cleanup-edge45.log`.
No evidence for a naturally shared IP or the signed-in desktop client.

<a id="x64-preview-rolling"></a>
## Windows x64 · Independent address checks, December 15

A deterministic timing test held one address open until the fourth check
started. The old fixed pairs timed out after the second address finished.
The [new scheduler](../crates/slipstream-windows-adapter/src/bin/system/media_engine/schedule.rs)
immediately reused the available worker, adapted to two completed Original
wins and left the other hostname independent. An error stops admission,
drains the other check and preserves both failures and cleanup errors.
Recheck the age of the oldest result after the final route check.

[5c2aac505](https://github.com/aiwaki/slipstream/actions/runs/49402672255)
passed 141 Windows system and 97 browser tests, the offline gallery assertions
and two driver cleanups. The [live test](TROUBLESHOOTING.md#windows-paired-gallery)
ran separately over SSH on the physical PC. The two local build hashes were

- System x64 `bf24bebe3374d7167d28060979500dcac9a02fc59bac4f60cbdb2b2540d2a1a8`
- Browser test x64 `ce179388d4e0e437113fb1c04e3353a2a20c6421f85546cb9190879fd69766c3`

Run 44 at 02:59 used the committed script with ordinary DNS and no zapret.
Five addresses per host. Flight won each independent full transfer.
The ordinary head start went from 650 ms down to 208 ms on the CDN and
193 ms on the mirror. Selection took 5.476 s, waiting for idle peers
261 ms, and the fresh browser after readiness 1.75 s. Compare the
[previous run](#x64-preview-handoff) at 7.178 s selection and 1.56 s
in the browser. Network variation prevents estimating a typical speedup.

Verified 29/29 images, both file hashes and 25 frame alpha planes per
animation. The test binary and Wintun owner reported 14 local connections
each, no Geph. All 14 names matched, zero relay errors. The owner reported
588,524 and 581,237 encrypted bytes. Confirmed adapter removal, original
route table, unchanged settings digest and removal of the temporary
directory. See `compare-edge44.log` and `cleanup-edge44.log` under the same
local continuity directory. The SSH session and the interactive Discord
processes belonged to separate Windows sessions. This was an isolated
Edge run, with no view into chats or confirmation of a live call.

<a id="x64-preview-handoff"></a>
## Windows x64 · One decision per connection, December 15

[9510a66ad](https://github.com/aiwaki/slipstream/actions/runs/49397824354)
passed 137 native tests and both driver cleanup checks. System x64 SHA-256
`3c879499829ebeb7f05ecc70fca14bc3695d401d6465ea65007e14e2d1118450`.
Five fresh DNS addresses per name, all ten independently selected Flight.
The preferred addresses varied. Each run below had a separate adapter
window and the same original settings digest after cleanup.

| Run | Physical PC, no winws or Geph | Result |
|---|---|---|
| 37 | Two Edge profiles using the preferred addresses, no delay in script | 58/58. Four hashes and four complete 25-frame proofs. 58 exact connections |
| 38 | Windows curl, two rounds on both sites, no address overrides | 4/4 full 471,047-byte HTTP 200 responses with matching SHA-256 |
| 39 | Windows curl parallel, ordinary Windows DNS | 17/17 from the Wintun source, correct status, type, length and SHA-256 on three avatars, twelve thumbnails and the full animation from both hosts |
| 40 | Same native gallery followed by unmodified Browser Preview | Native 17/17. Browser 2/12 thumbnails. Six additional connections with unrecognized hellos |
| 41 | Same system binary, only the browser relay changed | Native 17/17, Browser Preview 12/12 thumbnails and 3/3 avatars, six and three handoffs. All 25 connections exact, no relay errors |

Run 42 at 02:44 used a single fresh Browser Preview profile without
address overrides or a separate native download. The installed browser
loaded 29/29 over 14 local connections. It verified both full animation
hashes, all 25 frame alpha planes per animation and the image dimensions.
The browser test took 1.67 s after readiness. Independent preliminary
selection took 6.044 s. The system trial had zero relay errors. Some
browser sockets closed after the page finished. Keep the two counters
separate. See `compare-edge42.log` and `cleanup-edge42.log`.

[Run 43 at 02:49](https://github.com/aiwaki/slipstream/actions/runs/49400695729)
used the rebuilt pair at `41c2382da`. Native CI verified the 17 gallery
fixtures, 97 browser tests, 137 system tests and both driver cleanups.
The ignored live gallery ran separately on the physical PC. The two
local build hashes were

- System x64 `f7c610f13b6aacd031eeda54285223e9906b69dc0358e67556c1c98075225618`
- Browser test x64 `d1a56b5261810023f3c6a6a7c16e940f15ae93d779187817e128b171de29eaa1`

The gallery again verified 29/29, two files and 25 decoded alpha planes
each. The preview and system reports agreed on 14 local connections,
zero Geph. All 14 names matched, zero relay errors. Each of ten peers
independently selected Flight. The head start fell from 650 ms to
177 ms for CDN and 200 ms for Mirror. Selection took 7.178 s before
adapter readiness, the browser test took 1.56 s after it. Original
routes verified, settings digest unchanged, test folder removed.
See `compare-edge43.log` and `cleanup-edge43.log`.

The old browser relay split an already managed connection into several
TLS records. The scoped system trial only admits a single intact hello.
The [handoff](DECISIONS.md#windows-browser-media-handoff) leaves the
browser's original framing intact when the connected socket uses the
exact system route. Cover both the untouched client FIN and an invalid
header. A client format error cannot demote an upstream route.
The standalone browser and unmodified stock Edge are separate scenarios.
A verified fixture in a temporary profile cannot attest to the signed-in
Discord client, calls, streams or the normal system start command.

Local records under the existing continuity directory include
`compare-edge37.log` through `compare-edge41.log`, matching cleanup logs
and `cleanup-edge34-post.log`. Test files and profiles removed.

<a id="x64-fresh-wins"></a>
## Windows x64 · Changing winners during selection, December 15

A deterministic two-pair fixture reproduced a stale preference. After
two 100 ms wins the leader failed on two more peers. Its replacement
verified both in 300 ms, but the old speed record still won the tie
for peer five. The same issue persisted with a historical majority.
Both regression tests failed before the change. Two distinct recent
peers now affect the order on the next peer of that site. Repeating
one address cannot manufacture a streak. An ordinary delivery breaks
it. A different site cannot affect it. No proof is inherited by a
new peer and earlier verified peers keep their own decisions. Validate
the oldest timestamp of the entire joined pair before admitting either.
Both directions of a change in winner have been simulated. This does
not demonstrate a change in network conditions on the physical PC.

[Readiness build d2e20a8bd](https://github.com/aiwaki/slipstream/actions/runs/49396778272)
passed the offline Windows PowerShell checks, 135 native tests and both
driver cleanup checks. The version with updated ranking also passed
131 local tests, x64 clippy, the normal system check and the internal build.

<a id="x64-edge-readiness"></a>
## Windows x64 · Simultaneous cold starts and native resolution, December 15

[33681d345](https://github.com/aiwaki/slipstream/actions/runs/49394144555)
passed 133 native tests and both driver cleanup checks. Internal x64 SHA-256
`406f567877f702435435a8f56e973c68e1f66a7663d7143a31222fe673e5f0a6`.
Both sites had five addresses. Every peer independently verified Flight.
The ordinary head start for later checks fell from 650 ms to 194–219 ms
in the first run. A different winning method was exercised in tests only.

| Time | Run | Windows client | Result |
|---|---|---|---|
| 02:16 | 30 | Two cold Edge profiles with preferred answers | 0/58 despite 56 exact names and 0 relay errors |
| 02:17 | 31 | Windows curl, ordinary resolution, no pinned IP | Two rounds, both names, 4/4 HTTP 200 on Wintun, 471,047 bytes and matching SHA-256 each |
| 02:18 | 32 | Two cold Edge profiles with preferred answers | 0/58. Each profile reported 58 network-change errors |
| 02:19 | 33 | Same preferred-answer mode after 3.2 s | 58/58, all four 25-frame proofs and hashes. Selected peers delivered 1,225,729 and 1,210,716 encrypted bytes. No network-change or relay errors |
| 02:20 | 34 | Two cold Edge profiles after 3.2 s, normal browser DNS | Mirror 26/26, CDN 0/32. 14 exact names, 14 other outer ECH names, 14 relay errors, no network-change errors |

The temporary profiles reported numeric [NetLog](https://www.chromium.org/for-testers/providing-network-details/)
totals. Chromium defines [error −21](https://github.com/chromium/chromium/blob/main/net/base/net_error_list.h)
as a network change. This supports a startup race without identifying which
notification caused it. Delaying the readiness marker after route setup is
a measured workaround, not a DNS fix. Keep the packet loop running and
check current routes and cancellation before reporting readiness.
No retries, driver changes or account access. See `compare-edge30.log`
through `compare-edge34.log` in the local continuity directory. Runs 30–33
passed the post-checks. Run 34 reported adapter removal and original routes,
then SSH reset. At 02:31 SSH recovered. The independent settings digest
matched, no staged driver remained and the verified scratch folder was removed.

<a id="x64-edge-preferred"></a>
## Windows x64 · Independent verified addresses in Edge, December 15

[6f3cf08dd](https://github.com/aiwaki/slipstream/actions/runs/49392671460)
passed 130 native tests and both driver cleanup checks. Internal x64 SHA-256
`348039c9a7e147e4b224222990a875f6aec56bfc99e1329b085af723f5b28637`.
PowerShell on the PC rejected swapped, duplicate, missing and malformed
addresses before the browser check.

At 02:08–02:09 all ten transfers verified independently with Flight.
The control used `-BothSites -PinCurrentAnswer` in a fresh Edge profile.
The browser rendered all 29 public assets. Each sticker passed both
SHA-256 and the alpha check for 25 frames. There were 14 exact connections,
zero unclassified names, zero relay errors, no external zapret and no
Geph. The observed encrypted reply totals were 588,434 for the CDN and
581,283 for the mirror. Those totals were per name. The next control must
also check the individual preferred addresses.

This isolates a difference from [the default profile test](#x64-edge-pair).
Changing resolution for this one Edge instance can also change the visible
TLS name. This does not isolate a unique cause or establish that a normal
Discord Desktop session worked. No user DNS, proxy or browser preferences
changed. The adapter was removed, settings matched and the test folder
was deleted. See `compare-edge29.log` and `cleanup-edge29.log`.

<a id="x64-edge-pair"></a>
## Windows x64 · Both media sites in one Edge profile, December 15

[7530cc7aa](https://github.com/aiwaki/slipstream/actions/runs/49391083185)
passed 127 native tests and both driver cleanup checks. Internal x64 SHA-256
`9e19ac74995efcc34df8b8d598fe980878f84a335ae62fca6e63da99a9c98bc7`.

At 02:00–02:01 the release binary reached Edge after the stack fix.
Each of ten distinct endpoints passed its full public probe with Flight.
Default browser resolution in a fresh profile produced different results.

| Site | Avatars | Thumbnails | Sticker | Encrypted bytes via exact name |
|---|---|---|---|---|
| CDN | 0/3 | 0/12 | No response | 0 |
| Mirror | Not served | 12/12 | SHA-256 and 25 frames passed | 603,653 |

Of 41 TCP flows, 14 had an exact name, 14 had a different visible name
with ECH and 13 were unclassified. Fourteen relay errors. No attribution
of hidden names. The original routes, settings and driver state passed
post-checks and the test folder was removed. Evidence in
`compare-edge28.log` and `cleanup-edge28.log` in the local continuity folder.

<a id="x64-edge-stack"></a>
## Windows x64 · Paired selector stack usage, December 15

A separate mirror-only run at 01:51 hit the SSH command deadline.
No browser result. The subsequent digest and seven files matched and
the temporary directory was removed. Use length-bounded stdin and
verify the sent check before running it.

[725608b8f](https://github.com/aiwaki/slipstream/actions/runs/49390233224)
passed 127 native tests and both Windows cleanup checks. The physical
release build `85f880def18a50ff2291485c048653e2a0d11697a5adccf5eac26034ac8217a9`
exited with -1073741571 before Edge readiness. Application event 1000
at 01:56:01 reported `0xc00000fd` (stack overflow). The x64 PE reserves
1 MiB. LLVM unwind data and PDB symbols showed 422,408 bytes allocated by
`runtime::run` and 367,808 more by the nested selector's `block_on`.
The corresponding largest frames before pairing were 238,728 and
183,920 bytes. Box both legs and their inner probe futures, retain the
same executable stack reservation and reject a selector larger than
8 KiB at compile time. The largest frame in the new x64 build was
155,064 bytes. See the [paired retest](#x64-edge-pair). Receipts in
`compare-edge27.log` and `cleanup-edge27.log`. No adapter, driver or
settings residue observed by the post-check.

<a id="x64-edge-set"></a>
## Windows x64 · Every system IPv4 answer, December 15

[11081b0f5](https://github.com/aiwaki/slipstream/actions/runs/49387046750)
passed 123 native tests and both cleanup checks. Internal x64 SHA-256
`9f36005672046cb8025ee06e0017498edcbb3cca0f880b891fe87d298d46dfa3`.

At 01:40 each of the five CDN IPv4 addresses passed its own public sticker
check with Flight. Edge used its own DNS in an empty profile and displayed
9/12 thumbnails, no avatars and no full APNG. Of 13 TCP connections, six
had the exact name and seven carried a different outer name with ECH.
Seven relay errors, 84,247 encrypted reply bytes admitted on one peer,
49 outbound and 18 inbound datagrams. Counts alone cannot identify
private inner names, map the seven errors to particular assets or prove
that all Edge connections used system DNS.

The test reported adapter removal and route restoration. The next SSH
sessions reset after authentication. At 01:51 SSH was available again.
The seven files and settings digest matched, background driver checks
passed and the owned temporary folder was removed. Evidence under
`target/dist/system-preview/media018/engine-native/continuity/` in
`compare-edge25.log` and `cleanup-edge25-retry.log`.

<a id="x64-edge-hosts"></a>
## Windows x64 · One route with ordinary browser DNS, December 15

[000daf2e7](https://github.com/aiwaki/slipstream/actions/runs/49384883908)
passed 120 native tests and both cleanup checks. Internal x64 SHA-256
`08417abb9b1f30125f96fa8152d8d463244ab7971f83436331b366e6b4d718ba`.
Each run verified the fixed public sticker, selected Flight for one
address, then started a fresh Edge profile using ordinary DNS.

| Local time | Site | Avatars | WebP | Full APNG | Exact TLS names / TCP |
|---|---|---|---|---|---|
| 01:29 | cdn.discordapp.com | 0/3 | 9/12 | Failed | 6/6 |
| 01:31 | media.discordapp.net | Not served | 12/12 | SHA-256 and 25 frames passed | 7/7 |

Both runs reported zero relay errors. Every observed name matched.
The counts cannot show which requests missed the single route.
The failure could include connections to other addresses. Compare a
complete fresh DNS set before attributing the result to one cause.
No zapret, external Geph or proxy. Adapter and driver removed, settings
digests matched and scratch files removed. Receipts under
`target/dist/system-preview/media018/engine-native/continuity/` in the
adapter crate, `compare-edge23.log` and `compare-edge24.log`.

<a id="x64-edge-frames"></a>
## Windows x64 · Edge DNS and animation, December 15

[3d4c89fa8](https://github.com/aiwaki/slipstream/actions/runs/49382360870),
SHA-256 `460aaa2bd7c64f9bd1c42ec1d31940f260b29075e2269d21e0309dfd04e92fff`.
119 native tests and both cleanup checks passed. The selector now
retains a late ordinary success after an alternative's transient TCP
open error. Failed cleanup remains fatal. The Edge check accepts a
well-framed outer ECH extension with an exact public name and writes
the remaining bytes of a large verified hello after closing observation.

On the same physical x64 PC, fresh profiles, same public peer,
Flight selected independently each time. One page load per profile.

| Local time | Edge resolver | Decoded | Wintun local Discord / TCP | Additional evidence |
|---|---|---|---|---|
| 01:17 | Single current answer | 16/16 | 7/7 | Full sticker SHA-256, 0 relay errors |
| 01:21 | Default | 0/16 | 0/7 | Seven pass-through errors |
| 01:23 | Single current answer | 16/16 | 7/7 | SHA-256, 25 frames, 0 relay errors |

The updated check decodes the original HTTP response using ImageDecoder.
It hashes the 320 × 320 alpha plane for each frame in order and compares
the combined digest to an independent local decode. The same bytes must
pass the file digest. This establishes frame availability in Edge.
Discord Desktop playback is still open. No user browser, global DNS or
external proxy changes. No reference service or Geph. Route and settings
digests matched before and after each run. Logs next to the first Edge
receipts below are `compare-edge20.log` through `compare-edge22.log`,
their cleanup logs and the offline `frames-check2.log`.

<a id="x64-edge-first"></a>
## Windows x64 · Edge on the live /32, December 15

At 01:12 on the physical PC the internal
[2d1af5b67](https://github.com/aiwaki/slipstream/actions/runs/49381236015)
executable `9ec67ad8f2a1fb9466c989616528d71e915d64c8e25c3407b137432e8df95d94`
verified the public sticker using Flight in 200 ms. Isolated headless
Edge resolved the CDN to the same current IPv4 answer in its own
temporary profile. It decoded 0/16. All 20 TCP connections took the
unchanged pass-through path. Native tests had passed including a loopback
control preserving both sides of two connections on a shared IP.
The route and driver were removed. The settings digest matched.

A separate Edge request to a synthetic loopback name sent a 1,797-byte
record with the clear test name and an outer ECH extension. The initial
admission rule rejected any ECH, including [GREASE](https://www.rfc-editor.org/rfc/rfc9849.html#section-6.2).
The Flight trial also rejected a second write larger than one MSS.
This control did not inspect a live user session or distinguish GREASE
from real ECH. Receipts under the adapter target directory
`dist/system-preview/media018/engine-native/continuity/` include
`compare-edge19.log`, `cleanup-edge19.log` and `localhello.log`.

<a id="x64-auto-interrupt"></a>
## Windows x64 · Cancellation and next launch, December 15

A deterministic test made the ordinary result available between two
alternatives. The selector still started the second one. On
[da1b89cde](https://github.com/aiwaki/slipstream/actions/runs/49379173665)
the test confirmed only the first alternative started. An already running
probe still has to finish cleanup. 113 native tests and normal and forced
driver cleanup passed. The PC executable SHA-256 was
`685716621bcddf073f65801b1d587c580f037de059715c4fdc12e2c7a20f6946`.

Over SSH on the physical PC, Ctrl+C followed confirmation of the live
Wintun /32. At 01:01 the CLI reported interruption and route restoration
but SSH with a pseudo-terminal returned 0. A separate local exit-7
control also returned 0 through that terminal. At 01:02 the cancellation
check captured Windows ERRORLEVEL 1 in the remote shell, the interruption
message and verified restoration, with no gallery success. No forced
termination. Use an explicit remote status marker when testing Ctrl+C.

The subsequent ordinary launch of the same internal gallery at 01:02:28
selected Flight in 1,050 ms, then waited 131 ms for idle. All 15 clients
verified their fixed public bodies in 834–889 ms and the repeated sticker
passed in 481 ms. Wintun reported 16 local Discord connections, zero Geph
and zero relay errors. Every run verified original routes, settings
digests, absence of the driver, staging and reference service, and removal
of the uploaded directory. No installation, user profile or Desktop access.

<a id="x64-auto-gallery"></a>
## Windows x64 · Concurrent gallery and repeat, December 15

[Windows CI on c33c637ba](https://github.com/aiwaki/slipstream/actions/runs/49377508305)
passed all 112 tests and verified driver cleanup after both exits.
The physical PC used the x64 build (SHA-256
`c9b9dbdc8000def8c327445d653e730413670d3eb6f4bc1143794b677b45b812`)
via SSH. No zapret, winws, pre-existing WinDivert or Geph.

At 00:53, `--trial-adaptive-gallery` chose Flight in 1,018 ms, including
the ordinary relay head start. Its probe verified the public sticker in
196 ms. The ordinary probe was still pending, so it has no failure result.
Waiting for the TCP table took another 133 ms. The 15 Wintun clients
connected before any gallery GET started. The last row used a fresh
connection after all thumbnails and avatars had finished.

| Public asset | Verified HTTP 200 | Time per client |
|---|---:|---:|
| Avatars 0–2 | 3/3 | 1,803–1,834 ms |
| Different sticker thumbnails, 160 px | 12/12 | 1,802–1,895 ms |
| Repeat of the 471,047-byte APNG | 1/1 | 595 ms |

Each client verified length and SHA-256 independently against the
[public image pins](../crates/slipstream-windows-adapter/src/bin/system/media_check/gallery.rs)
or the larger sticker pin. Local 16, Discord 16, Geph 0. The trial
verified adapter removal and route restoration. Route, DNS and proxy
settings digests matched before and after. Temporary files were removed.

At 00:55 on the same PC, isolated headless Edge 159 decoded separate
copies matching all 16 pinned SHA-256 values as three 256×256 images,
twelve 160×160 images and one 320×320 APNG. The local page contained
only embedded data and no network sources. The temporary profile was
removed. This establishes image decoding only. Browser-originated
transport and animation in the installed Discord client remain open.

<a id="x64-auto-trial"></a>
## Windows x64 · Automatic strategy selection, December 15

At 00:36 on the physical PC, [2bde7f415](https://github.com/aiwaki/slipstream/actions/runs/49374042678)
passed native driver cleanup on both exits. Over SSH, the ordinary
relay did not complete in 5,599 ms. The candidate returned the verified
471,047-byte sticker in 231 ms. Windows then failed the idle-peer check
before the adapter opened. A later snapshot was idle. The earlier check
did not distinguish a closing connection from other active connections
or a table error. The route and settings digest remained unchanged.

At 00:45, [3282c7986](https://github.com/aiwaki/slipstream/actions/runs/49375782122)
passed 106 native tests and both cleanup checks. Two trials on the same
physical x64 PC used separate DNS selections. Each used the same peer
for selection and the Wintun clients. Only the reserved sockets and one
temporary /32 were admitted. No zapret, winws, pre-existing driver or Geph.

| Trial | Ordinary failure | Alternative verified | Wait for idle | Wintun response times |
|---|---:|---:|---:|---|
| Sequential | 5,241 ms | 259 ms | 3,650 ms | Sticker 528 ms, avatar 239 ms |
| Concurrent | 5,252 ms | 290 ms | 3,537 ms | Stickers 494 and 534 ms |

Both parallel client connections had to exist before either request.
All four Wintun transfers verified HTTP 200, length and SHA-256. Each
trial counted two local Discord flows, zero Geph, verified adapter and
route restoration and removed staging. Settings digests matched.
These are client times after strategy selection. The fixed controls
cdnjs.cloudflare.com, www.cloudflare.com, example.com, github.com,
discord.com and media.discordapp.net did not share an IPv4 address with
cdn.discordapp.com at lookup. No live shared-address result.

A separate learning regression affected ordinary browser and system mode.
When the same peer repeatedly delivered 300 KiB and then failed,
provisional progress cleared the failed-peer history each time. That
could renew one same-mode retry indefinitely. Track that retry across
provisional address hints, and test two complete mode sweeps, a parallel
transfer and an old ticket. Small replies cannot renew the preference.
All 40 selected adaptive and relay tests passed over SSH, including the
three new cases.

<a id="x64-first-flight"></a>
## Windows x64 · Standalone full sticker, December 15

Physical PC over SSH. No zapret, winws, pre-existing WinDivert or
Geph in the checks. [Windows CI on a55b254f2](https://github.com/aiwaki/slipstream/actions/runs/49371646233)
passed 104 tests and verified driver cleanup after both exits. Separately
40 adaptive and relay regressions passed on the PC. All runs below used
the same sticker and B–D–D–B protocol, one fresh DNS selection per row,
one pinned peer per row, fresh connections and one request per transfer.
The two 471,047-byte successes in each passing row verified HTTP 200,
length and SHA-256. Desktop was not involved.

| Local time | Input on the independent Rust path D | Ordinary relay B, body bytes | D, body bytes or full transfer time |
|---|---|---|---|
| 00:26 | Generated example name, a55b254f2 | 24,970 / 23,590 | 10,941 / 11,280 |
| 00:28 | Local control with the pinned public data sample from [1.9.6](#alt11-windows) | 24,484 / 23,612 | 266 / 206 ms, both complete |
| 00:29 | Fresh rustls data as in the first row, only the configured fixture name changed to match the public sample | 23,590 / 24,472 | 259 / 229 ms, both complete |

The generated case did not use any third-party sample bytes, lists or
executables. The extra name is never resolved or dialed. Certificate
validation and the HTTP destination stayed on the Discord CDN. The
difference matters on this line. Peer selection, handshakes and time
varied between rows, so this cannot identify a device or establish a
universal rule. Keep the failed generated case separate from the passing
control and the standalone implementation.

Compared remote file hashes, settings digest and absence of conflicting
services, processes and staging before and after each run. Removed each
temporary directory. Local evidence under the Windows adapter's
`target/dist/system-preview/media018/engine-native/continuity/` includes
`adapt-regression.log`, `compare-flight.log`, `compare-flightref.log`,
`compare-flightname.log` and corresponding cleanup logs. No archive data
in either preview.

<a id="x64-package-730d9b6b"></a>
## Windows x64 · Standalone archive from 730d9b6bd, December 15

Built the ordinary `system-preview` binary without the internal packet
or media engine features. The [native CI job](https://github.com/aiwaki/slipstream/actions/runs/49368442585)
tested the same source with the internal feature enabled. It passed
102 tests and verified driver cleanup after both exits. Separately,
the extracted five-file archive was checked by hash and run via SSH
on the physical x64 PC at 00:08. No zapret, winws, WinDivert or Geph
in the test. Preflight passed. No adapter, external settings or
application install changed. Removed the test files from the PC.

| Check | Result |
|---|---|
| `--check-discord-media`, one request for the public PNG | 23,623/471,047 body bytes. The socket and relay both counted 29,157 bytes at 238 and 5,255 ms. No bytes queued. The client timed out within a TLS record. |
| Separate `--save-discord-media`, same public sticker ID, 160 px WebP | 6,114 bytes matched the previous SHA-256. Decoded at 160 × 160 with alpha after copying back. This only tests the thumbnail saver. |

The archive is unsigned and local. Receipts under the adapter's
`target/dist/system-preview/730d9b6b/` include `source.txt`, `SHA256SUMS`,
`test-x64.log` and `thumb.webp`. ZIP SHA-256
`6d5d8dfdbc5c81c153894fc7977bc2e0f9ad466f5863bbc1887460cd85f240c2`.
Do not count this as an installed app test. The next media candidate
must improve the single-response result on this same connection.

<a id="x64-tun-output"></a>
## Windows x64 · Delivery to the adapter under pressure, December 15

After the [UDP socket queue](#x64-media-queues) the packet loop could
still drop a reply when Wintun refused to allocate a send buffer.
[Wintun 0.14.1](https://git.zx2c4.com/wintun/tree/api/wintun.h?h=0.14.1)
reports a full ring before allocation. The Windows wrapper returns
`WouldBlock` there and has no failure path between allocation and send.

Injected this result at the second of three actual IP fragments from the
in-memory stack. The original loop delivered two fragments. With the
[bounded wait](DECISIONS.md#windows-adapter-pressure), the sender tried
frames 1, 2, 2, 3 and the receiver got 1, 2, 3. It reconstructed exactly
one 4,068-byte UDP payload from the original peer. Persistent pressure
on two frames counted two drops, with the remaining frame delivered.
Device failure aborted delivery. Cancellation during the one-millisecond
wait prevented both a retry and the rest of the batch.

The physical x64 PC passed four native tests over SSH at 00:06. The
shim simulated allocation failures. No live Wintun activation, call,
stream or change to user routing. This loss cannot explain the earlier
external TCP stall [without an adapter](#x64-media-fragments).
The test executable was removed. Local receipts in
`target/dist/system-preview/media018/engine-native/continuity/` include
`ring-red.log`, `ring-green.log`, `native-t4.log` and `native-t4.out`.

<a id="x64-media-queues"></a>
## Windows x64 · Shared UDP ports and TLS handoff, December 14

### Local regressions and native Windows verification

A speculative upstream socket closed while the client was still sending a
ClientHello. At `e94814d41`, the handoff discarded it only if the parser
returned a hostname. Without a hint, the gateway kept the empty, closed
socket. The loopback regression failed on that socket. Rechecking a
ClientHello prefix independently of the hint now covers an unapproved
multi-record name and a ninth record. Replaying the buffered bytes to the
reader preserved the entire input. A queued reply followed by FIN was
still readable exactly once. This happens before the first upstream write,
so it cannot explain the later stall in a response.

On the receive side of UDP, the relay used to consume a socket reply
before discovering that smoltcp could not accept it. Both a full 64-slot
queue and a 64 KiB queue with 23 contiguous bytes left lost a 74-byte
discovery response. With the [queue check](DECISIONS.md#windows-udp-capacity)
the datagram stayed on the socket, a different port progressed immediately
and the client received the original reply once after draining the queue.
With one available slot in each of two full passes, the two busy pairs
went from 2/0 deliveries to 1/1.

All 28 selected tests passed on the owner's native Windows x64 PC over
SSH at 23:52, including all four regressions. Local relay sockets and an
in-memory client only. No Discord session, call, stream or live adapter.
The test binary was checked by SHA-256 and removed.

### Controlled transfers without the reference service

23:48, an unshipped variant combined the ordinary relay's three records
with the [two-segment engine](#x64-media-engine). It checked that the
reassembled ClientHello matched the original and that both writes fit
the measured MSS. In both candidate connections the server acknowledged
the second segment out of order. One delivered 23,115/471,047 bytes.
The other had a 465-byte gap in the observation and no validated HTTP
headers. The surrounding relay transfers stopped at 23,634 and 24,474
body bytes. Neither path passed. No change to the shipped transport.

23:52–23:53, a separate HTTP/3 client ([quic-go v0.66.0](https://github.com/quic-go/quic-go/tree/v0.66.0))
used the first IPv4 address from Windows for each host and ordinary
certificate verification. The Google control returned HTTP/3 200 with
12,526 bytes in 149 ms on QUIC v1 and replied to the v2 negotiation
without offering v2. On the Discord CDN, both versions reached the
three-second handshake idle timeout. A separate QUIC v1 pair used the
verified current HTTPS record's ECH configuration with the default key
exchange and X25519 only. Neither completed the handshake. These are
single-peer checks, independent of the [earlier .NET series](#x64-current-http3).
They do not establish where requests or replies stopped.

The remote checks found no reference service or winws process. Route,
DNS and proxy fingerprints matched before and after, the internal driver
was released and the remote test files were removed. Receipts in
`target/dist/system-preview/media018/engine-native/continuity/` include
`declined-red.log`, `declined-green.log`, `native-t3.log`, `native-t3.out`,
`compare-11.log`, `cleanup11.log`, `version-test.log` and `h3ech.log`.

<a id="x64-media-fragments"></a>
## Windows Discord · Split ClientHello and delayed discovery, December 14

### What changed

A TCP read boundary and a TLS record boundary have different effects.
With one real 1,497-byte Go ClientHello the system parser recognized the
host across TCP reads, but missed it in all 1,491 ways to divide the
message into two records. The browser relay rejected the first three
splits before connecting to the site. After the [bounded fixes](DECISIONS.md#windows-discord-fragmented-hello),
all 1,491 divisions reassembled correctly. Both accepted and declined
hints preserved every input byte, including the following change of
cipher spec. This offline check does not establish that Discord uses
a fragmented ClientHello.

23:41, physical x64 PC via SSH. A disposable Rustls test client divided
the first handshake after one byte. Two fresh local gateway connections
used the same current CDN address, no real account or virtual adapter.
The gateway had to match its Discord media policy on both connections.
Neither was sent through Geph. Certificate validation, HTTP status,
content length and the pinned file digests were unchanged.

| Response | HTTP body | Encrypted bytes read / forwarded | Result |
|---|---:|---:|---|
| Avatar | 1,268 / 1,268 | 6,407 / 6,407 | SHA-256 verified |
| Sticker | 23,589 / 471,047 | 29,095 / 29,095 | Partial TLS record |

At 240 ms and 5,249 ms Windows reported the same 29,095 incoming
bytes with no queued bytes and a 65,535-byte receive window. The local
read timer expired after 5,009 ms of silence. Fixing classification
restores the early handshake here but does not explain the later stall.

The UDP test reproduced a different race. The first discovery reply
arrived on the old socket while the relay created a replacement.
Rechecking the old socket preserved the source port and delivered the
reply exactly once to the simulated client. The test uses real loopback
UDP and the in-memory IP stack. It neither joins a call nor excludes
late arrivals after the last check. The x64 PC passed all 36 selected
tests including this case, TLS and the internal engine.

### Additional external controls

Each row used one peer and fresh connections, without the reference
service. The internal comparisons follow [B–D–D–B](#x64-media-engine).
The one-byte **TCP segment** in the first row is unrelated to the
one-byte **TLS record** above.

| Local time | Controlled change | Existing relay B, body bytes | Candidate D |
|---|---|---|---|
| 23:22 | Only separate the first byte of the original record in TCP order, from the [reference comparison](#alt11-windows) | 23,590 then no verified headers | Both failed before HTTP |
| 23:25 | Go TLS 1.3, 1,497-byte record, measured MSS 1,388, writes 109 + 1,388 | 23,105 and 22,265 | No incoming bytes on either connection |
| 23:28 | Preserve the original 106-byte first write, divide the remaining 1,391 bytes between two segments | 22,232 and 23,109 | No incoming bytes on either connection |

Only the two-write size compatibility change remains in the internal
diagnostic. It still verifies the two observed payloads and their
adjacency. The three-segment experiment was discarded. None of the
trials reproduced the full [reference profile](#alt11-windows).
They cannot identify which of its other behaviors made the difference.

At 23:36 the system DNS HTTPS record supplied a different public ECH
configuration than at 21:41. Verified it before the test. A client-only
control used TLS 1.3 with X25519 to fit the entire opening write in one
MSS. Neither ordinary TLS (265 bytes) nor ECH (440 bytes) completed a
handshake in either order within six seconds. No change to product TLS.
Compare [accepted ECH through the relay](#x64-media-https).

Verified cleanup, no zapret or winws, and unchanged route, DNS and
proxy digest. Adapter-local receipts in
`target/dist/system-preview/media018/engine-native/continuity/` include
`compare-{8,9,10}.log`, `cleanup10.log`, `echcheck.log`, `fragment-red.log`,
`native-t2.log`, `combined.log` and `fragcheck.log`. The last network
fixture executable had SHA-256
`dff00f883fa6170b50b7d4567f56073403429612874aa61e34292af0528bd7e3`.

<a id="x64-media-engine"></a>
## Windows Discord · Standalone x64 engine, December 14

Ran the [internal comparison](DECISIONS.md#windows-media-engine) over SSH
on the physical x64 PC. Each row uses one current public CDN peer, four
fresh TCP and TLS sessions, the same Rustls verifier and one GET per
established TLS session. The first and last transfers use the existing
relay (B). The middle pair use the candidate (D). A complete response
must verify the full [471,047-byte animation](#x64-sticker-reuse).
Rows may use different peers. No input from Discord Desktop.

| Local time | Candidate | B, body bytes | D, body bytes or failure | D, body bytes or failure | B, body bytes |
|---|---|---:|---:|---:|---:|
| 22:37 | `f3e656896`, observe first TCP write before the next write | 23,623 | TLS reset | TLS reset | 23,623 |
| 22:39 | Return the original two segments in reverse order | 23,601 | 23,601 | 23,111 | 23,635 |
| 22:40 | Return the original TLS header separately first | 23,601 | TLS reset | TLS reset | 23,601 |
| 22:48 | `de7d2ffc5`, two segments and independent incoming counters | 24,482 | 23,601 | TLS reset | 23,590 |
| 22:50 | Wait up to 180 ms for the first reply | 24,470 | 22,232 | No validated HTTP header | 23,601 |
| 22:51 | Observe acknowledgments passively | 23,589 | 24,472 | No validated HTTP header | 24,970 |

The 22:39 candidate received valid HTTP headers but both reads stalled
inside a TLS record for almost 18 seconds. The 22:40 variant was discarded.
The initial [isolated Windows lifecycle test](https://github.com/aiwaki/slipstream/actions/runs/49349421800)
covered normal shutdown and killing the parent process while its owner
could still run. It made no network requests to the CDN.

The [second lifecycle check](https://github.com/aiwaki/slipstream/actions/runs/49351671851)
passed 88 native tests plus both owner cleanup cases. On the physical
PC at 22:48 the first D transfer had 22 inbound data segments. The
read-only driver handle saw 29,030 unique encrypted bytes with no
internal gaps, overlaps, FIN or RST. Windows TCP reported 29,030 bytes
in, zero queued, zero unacknowledged and no retransmission. The eight-second
deadline fired with a partial TLS record. The second D session
had zero observed ingress and 260 retransmitted bytes. Winsock reported
a reset, which does not establish that an RST packet was received.

At 22:50 both D sessions received a [selective acknowledgment](https://www.rfc-editor.org/rfc/rfc2018#section-3)
for exactly the second segment before releasing the first. Windows
reported 260 retransmitted bytes in each. The two inbound totals matched
TCP at 27,736 and 22,519 bytes. In the second sample the observed ranges
had an internal gap of 6,095 bytes. That observation alone cannot locate a
loss. Discarded the wait. The retained diagnostic counts SACKs passively
and never uses them to qualify delivery. A missing matching SACK does
not prove the peer received data in order.

At 22:51 both D transfers showed the expected SACK with no Windows
retransmissions. The driver and TCP again agreed on unique encrypted
bytes (30,039 and 29,804). The second capture had a 465-byte internal
gap. Both receive queues were empty at the deadline. The observed
reordering was real, but insufficient. None of the 12 candidate or 12
baseline transfers verified the complete PNG. No evidence that extending
the relay timeout, retrying this split or enabling Wintun would fix it.

All six series checked file hashes and absence of zapret, winws/2,
WinDivert services and driver staging before and after the test.
The digest of IPv4 routes, DNS servers and the SSH user's proxy values
was unchanged. No Geph route, installation or activation of Wintun.
Verified removal of the temporary Windows directory. No media test with
the logged-in client, voice or video. The physical x64 test executable
in the last row had SHA-256
`8c898788f3315d8d395cba72c966678fcb4c18ba5e2cf65e3f2d6575d4d02552`.
Adapter-local receipts in `target/dist/system-preview/media018/engine-native/`
include `compare-{1,2,4,5,6,7}.log`, `cleanup7.log` and `tests7.log`.

<a id="x64-current-http3"></a>
## Windows Discord · HTTP/3 across the current CDN answer, December 14

The [earlier HTTP/3 timeout](#x64-media-browser) did not establish
which peer the client used. At 22:03–22:04 local, a temporary .NET
8.0.19 client on the physical x64 PC requested the same public PNG
separately on all five public IPv4 entries returned by Windows
for `cdn.discordapp.com`. It retained the [TLS server name](https://github.com/dotnet/runtime/blob/v8.0.19/src/libraries/System.Net.Http/src/System/Net/Http/SocketsHttpHandler/HttpConnectionPoolManager.cs#L242-L254)
and [HTTP authority](https://github.com/dotnet/runtime/blob/v8.0.19/src/libraries/System.Net.Http/src/System/Net/Http/SocketsHttpHandler/Http3RequestStream.cs#L524-L531)
of the requested host. Each request used a fresh client with normal
certificate validation, HTTP/3 only, no cookies, proxy, redirects or
ranges, and a 15-second deadline. There was no default IPv6 route or
preferred global IPv6 address at the preceding check.

| Request | Result | Elapsed ms |
|---|---|---|
| Control, `www.google.com/robots.txt` | HTTP/3 200, 12,526 bytes | 251 |
| Full animation, addresses 1–5 | Five QUIC `ConnectionIdle` failures, no verified body | 10,013 / 10,006 / 10,014 / 10,012 / 10,005 |

No working HTTP/3 peer was found in that answer. This does not identify
the cause of the idle timeout or establish a failure for all QUIC traffic.
The [TCP transfers](#x64-media-data-segments) are separate observations.
One end-to-end TLS stream cannot be continued by appending bytes fetched
by the [separate range client](#windows-discord-explicit-image-save-2026-12-13).
TLS [authenticates records in their connection context](https://www.rfc-editor.org/rfc/rfc8446#section-5.3).
Keep the single-response and Discord Desktop checks open.

No zapret, winws/2 or WinDivert/14 at the checks. No change to UDP
handling, Windows routes, DNS, services or installed applications.
Temporary Windows files removed. Adapter-local receipts in
`target/dist/system-preview/media018/h3-current/{sample.cs,run-a.log}`.

<a id="x64-media-delivery"></a>
## Windows Discord · Partial writes and file publication, December 14

The client accepted three bytes of a seven-byte reply before closing.
The old relay reported zero. The new counter advances on each successful
write, even if the next one fails or the task is cancelled. Only a
completed block contributes to TLS learning. The deadline covers the
entire block. This does not explain an empty upstream receive queue.

The separate save command used to create its destination before writing.
A write or sync failure could leave a truncated file blocking another
attempt. It now writes a new temporary file in the same directory and
syncs it before [renaming without replacement](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-movefileexw).
Tests cover failed writes, failed sync, retry, a busy temporary name and
a destination created during the save.

At 21:55–21:57, 31 relay and 10 save tests passed on the physical
Windows x64 PC over SSH. Two public page tests were ignored. The two
host suites passed 152 tests with four ignored. Local release executable
SHA-256 `b576b1500119e55a9959ee0ec19b26f850e4a8d5c440bca1e062f146c2aef315`.
Both commands passed package preflight. Neither activated Wintun or Geph.
No reference service, process or driver found before or after.

| Command | Result on the physical PC |
|---|---|
| `--check-discord-media` | Exit 1. Body stopped at 23,601/471,047. Read and forwarded 29,066 encrypted bytes. The last read with data was at 267 ms. At 5,268 ms the queue was empty, the peek would have blocked and the local record deadline had fired. |
| `--save-discord-media` | Exit 0 in 6,748 ms. Independently checked the file on disk against 471,047 bytes and SHA-256 `3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c`. |

Temporary Windows directories removed. Desktop rendering remains unverified.
Receipts under the adapter's `target/dist/system-preview/media018/` include
`delivery-x64/{before,checks,cross,release,actual}.log` and
`ss-delivery-{preview,system}/native.log`.

<a id="x64-media-data-segments"></a>
## Windows Discord · The same segment count at different offsets, December 14

21:46–21:51, physical AMD64 PC over SSH. No zapret, winws/2 or
WinDivert/14 before or after each test. Each transfer used a fresh
verified TLS connection and one HTTP/1.1 GET for the public 471,047-byte
animation. No Wintun activation, Geph, driver, route or DNS changes.
The test programs checked the uplink, used only their own connections
and were removed from Windows after verification.

On one current CDN IPv4 peer, only the requested receive buffer changed.
The [Windows TCP counters](https://learn.microsoft.com/en-us/windows/win32/api/tcpestats/ns-tcpestats-tcp_estats_data_rod_v0)
count segments carrying data in each direction. They started at zero
and were sampled on the final read with data, at the read deadline and
after a nonblocking peek. The last three samples agreed on every leg.

| Receive buffer readback | Body bytes | TLS bytes read and forwarded | Data segments in + out | Elapsed ms |
|---:|---:|---:|---:|---:|
| 65,536 | 23,589 | 29,063 | 22 + 3 | 5,262 |
| 1,024 | 5,310 | 10,495 | 21 + 4 | 3,755 |
| 1,024 | 5,306 | 10,496 | 21 + 4 | 3,504 |
| 65,536 | 24,609 | 30,238 | 22 + 3 | 5,386 |

All four sent 493 data bytes. At timeout the receive queue, reassembly
backlog and unacknowledged writes were empty. The peek would have blocked.
This argues against a fixed file offset or a 24 KiB relay buffer.
It resembles the [Mac observation](#windows-discord-same-uplink-comparison-2026-12-13)
with different OS counters. These samples cannot identify who stopped
delivery or establish an on-wire limit. Do not use 25 as a routing rule.

Two other controls gave no viable alternative. On each asset hostname
the system resolver's HTTPS record listed the same five IPv4 addresses
as its A records. In a separate same-peer comparison the ordinary relay
received 23,601 body bytes twice. Changing the first write to a complete
TLS record twice produced a reset before HTTP. No final segment count
was available on the resets.

Four independent client requests then shared a single System Preview
gateway and its in-memory learning. This time the production selector
chose both the peer and the mode. Peer numbers are local indices.

| Request | Peer | Mode | Body bytes | TLS bytes read and forwarded | Data segments in + out |
|---:|---:|---:|---:|---:|---:|
| 1 | 0 | 5 | 23,601 | 29,132 | 22 + 3 |
| 2 | 1 | 5 | 24,959 | 30,270 | 22 + 3 |
| 3 | 2 | 64 | 24,473 | 29,907 | 22 + 3 |
| 4 | 3 | 16 | 24,484 | 30,237 | 22 + 3 |

Learning switched candidates. Each response still stalled inside a
TLS record. The local read deadline fired once per request. No complete
response, successful desktop test or release candidate resulted.
Local receipts under the adapter's `target/dist/system-preview/media018/`
are `ss-rx-count/ordered.log`, `ss-address-check/compare.log`,
`ss-record-boundary/ordered.log` and `ss-live-modes/session.log`.

<a id="x64-media-https"></a>
## Windows Discord · One GET with negotiated ECH, December 14

21:40–21:43 on the physical x64 PC, no zapret or WinDivert. The configured
Windows resolver returned an HTTPS record for each media host. Only
`cdn.discordapp.com` advertised a public ECH configuration in this sample.
A temporary client used that configuration with certificate verification
and no fallback. A separate direct connection timed out during TLS after
14 seconds. It had no address pin shared with the following pair.

The pair used one validated CDN IPv4 address, the original uplink, the
same local relay and two fresh connections. An isolated Go 1.26.2 client
used standard [TLS](https://pkg.go.dev/crypto/tls@go1.26.2#ConnectionState)
over private pipes, no listener or account. It sent one HTTP/1.1 GET per
connection after verifying the server. Both received HTTP 200 with a
declared length of 471,047 bytes.

| TLS 1.3 client | Body received | Encrypted bytes read and forwarded | Final peek |
|---|---:|---:|---|
| Ordinary | 23,097 | 29,121 | would_block |
| ECH accepted | 22,232 | 28,222 | would_block |

Both failed the full-file check. No reverse-order run, change to TLS in
the product or change to DNS settings. The client controls ECH. Neither
measurement establishes which device or service stopped delivery.
Verified removal of temporary Windows files. Local logs in the adapter's
`target/dist/system-preview/media018/` include `ss-media-https/first.log`,
`ss-cdn-client/first.log` and `ss-native-pair/first.log` (pair exit 1).

<a id="x64-media-open-progress"></a>
## Windows Discord · Live peer after a failed TCP open, December 14

Two concurrent downloads on A and B delivered over 256 KiB each.
B was preferred. A new TCP open to B failed before reaching the relay.
The [earlier recovery](#x64-media-parallel-hint) only noticed a strategy
ticket change, so the next complete record from A left the preference
empty. The new two-socket regression failed at `restored.is_some()`.

Both previews now notify active downloads when a matching TCP failure
withdraws a live media preference. The strategy and expiry stay unchanged.
Only a still-eligible transfer on a different, nonfailed address can
reclaim the vacancy on a new complete record. A late failure cannot
withdraw its replacement. The parallel tests also exercise a partial
record, the failed peer still sending, and the original EOF case.

At 21:37 the physical x64 PC passed 20 selected native tests over SSH.
Local preview tests passed 75 with four ignored. Windows x64 Clippy
passed for both previews. The earlier single-response stalls below
256 KiB never exercise this recovery. No installed app was replaced.

At 21:36, before this change, an isolated x64 client called the existing
`timeout_media` range downloader with one public PNG. The in-memory
result matched 471,047 bytes and SHA-256
`3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c`
after 10,443 ms, 58 local Discord connections and zero Geph connections.
This only verifies the opt-in downloader. The desktop client's TLS
stream cannot be divided into additional HTTP requests by the relay.

<a id="x64-media-reassembly"></a>
## Windows Discord · Reassembly and readable bytes, December 14

21:30–21:31, physical x64 PC. Five fresh connections to the current
IPv4 endpoints for `media.discordapp.net`, one verified TLS GET per
connection for the public animation. All five timed out inside a TLS
record with 16,785–24,493 body bytes. The instrumented client sampled
EStats only for its own sockets. At the final peek all five showed
`would_block`, no readable bytes, and identical through, read and
forwarded counts. The receive counters were stable across the peek.

| Sample | DataBytesIn | ThruBytesReceived | Relay forwarded | CurReasmQueue | CurAppRQueue |
|---|---:|---:|---:|---:|---:|
| 0 | 30,210 | 28,816 | 28,816 | 0 | 0 |
| 1 | 29,183 | 29,183 | 29,183 | 0 | 0 |
| 2 | 27,890 | 22,194 | 22,194 | 7,120 | 0 |
| 3 | 27,758 | 27,758 | 27,758 | 0 | 0 |
| 4 | 30,042 | 30,042 | 30,042 | 0 | 0 |

Sample 2 had one duplicate acknowledgement and data awaiting TCP
reassembly. The [queue measurement](https://learn.microsoft.com/en-us/windows/win32/api/tcpestats/ns-tcpestats-tcp_estats_rec_rod_v0)
spans sequence numbers. It does not measure bytes missing from the file.
[DataBytesIn](https://learn.microsoft.com/en-us/windows/win32/api/tcpestats/ns-tcpestats-tcp_estats_data_rod_v0)
includes retransmissions. Sample 0 also had a difference but no
reassembly backlog. No evidence of readable data left behind by the
relay in these five runs. The point of interruption remains unknown.

At 21:32, on one fresh `cdn.discordapp.com` address, starting TLS after
two or seven seconds of idle TCP did not restore delivery. The original
TLS controls timed out before validated headers at 18 seconds. The
normal relay stopped at 23,623 and 24,476 bytes.

All of the above PC checks verified the executable hash and the absence
of zapret, winws/2 and WinDivert/14 before and after each run. Temporary
executables were removed. No driver, desktop session or network changes.
Local logs under `crates/slipstream-windows-adapter/target/dist/system-preview/media018/`
include `ss-media-rx/full.log`, `ss-media-idle/first.log`,
`ss-asset-save/first.log`, `ss-open-recovery/native.log` and
`parallel-open-x64/{before,after,full,clippy}.log`.

<a id="x64-media-receive-counters"></a>
## Windows Discord · Receive statistics on one socket, December 14

At 21:26 on the physical x64 PC a new SSH session could enable EStats
for one connection in the temporary media probe. It fetched one public
sticker using the local TLS relay. No zapret, winws or WinDivert was
active at either check. Network settings were unchanged and the remote
probe was removed after the run.

At 253 ms and 5,267 ms, Windows reported 22 data segments and 29,229
bytes in both `DataBytesIn` and `ThruBytesReceived`. The final relay
counts were `read=forwarded=29229`. Both queue samples were empty and
the advertised receive window was 65,535 bytes. The local read deadline
expired inside a TLS record after 5,014 ms without HTTP progress.
Only 23,601 of 471,047 body bytes arrived.

The receive counters stopped growing in this sample. It cannot identify
where delivery stopped, or explain the [earlier mismatch](#x64-media-final-peek).
This probe predates the final socket peek. Record both observations on
the same connection before drawing a conclusion about that mismatch.

<a id="x64-media-final-peek"></a>
## Windows Discord · Final socket read over SSH, December 14

On the physical x64 PC the configured SSH login had a standard token.
At 21:14 a temporary probe tried to [enable TCP receive statistics](https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-setpertcpconnectionestats)
on its own socket. Windows returned error 5 before the probe sent a GET.
At 21:16 a separate read-only probe reported all three groups unavailable
and completed the measurement. HTTP body progress stopped at 8,052 bytes.
The [TCP counter](https://learn.microsoft.com/en-us/windows/win32/api/mstcpip/ns-mstcpip-tcp_info_v0)
rose from 13,182 to 30,270 bytes. The relay read and forwarded 13,182.
The readable queue was empty at both samples. No evidence identifies
the reason for the difference.

The [diagnostic reader](../crates/slipstream-windows-adapter/src/bin/preview/relay/socket_observer.rs)
now checks the nonblocking socket once with [MSG_PEEK](https://learn.microsoft.com/en-us/windows/win32/api/winsock2/nf-winsock2-recv)
if the relay observed neither EOF nor a read error. The result is a
separate snapshot. Only `--check-discord-media` collects it. No data
is consumed or logged. At 21:18 seven native tests passed, including
unread data, pending read, EOF and reset. Strict cross-Clippy passed.
The release check stopped at 23,589/471,047 body bytes. At 5,243 ms
`end_peek=would_block` and `bytes_in=read=forwarded=30104`. No additional
byte was readable then. The earlier mismatch did not recur in this test.

No zapret, winws/2 or WinDivert/14 before or after. No use of Geph,
new privileges, driver activation or route changes. Windows scratch files
were verified and removed. Logs under
`crates/slipstream-windows-adapter/target/dist/system-preview/media018/`
are `ss-tcp-check/nonadmin.log` and
`reader-peek-x64/{system-check.log,native-observer.log,strict.log,remote-SHA256SUMS}`.

<a id="x64-media-parallel-hint"></a>
## Windows Discord · Parallel transfers and the external socket, December 14

Two concurrent transfers crossed 256 KiB. B replaced A as the preferred
address, then B ended mid-record. A kept delivering complete records, but
the relay checked progress only at the first threshold crossing. A local
regression reproduced the lost hint. The final test uses two loopback TCP
connections. An extra record on A cannot displace B. After B fails, a
partial record still gives A no preference. Completing it restores A with
a fresh ID. A later truncation on A withdraws only that ID. A session
counter avoids another table lookup on every record. The host, ticket,
expiry and peer checks in `Learning` still decide eligibility.

At 20:51 native x64 over SSH passed all 17 selected tests, including
the two-socket case. Local tests and Windows Clippy also passed.
The release-mode binary with SHA-256
`87270256df641e25b8eb9ad0a3dc3b4cc47e5e0993838885d31d04621dcd009a`
failed its single public GET at **23,623/471,047** bytes, below the
preference threshold. Windows delivered 29,191 encrypted bytes by 243 ms.
At 5,253 ms all 29,191 had been forwarded, with zero queued bytes and no
observed socket close. The application deadline expired inside a record.
No zapret, WinDivert or winws detected before or after. Geph routing was
off. No installation or network changes. Verified Windows scratch removal.
Logs under `crates/slipstream-windows-adapter/target/dist/system-preview/media018/parallel-hint-x64/`
include `before.log`, `after.log`, `native-parallel.log`, `system-check.log`
and `remote-SHA256SUMS`.

The [Wintun trial](#x64-wintun-media) and the driver-free gateway check
share the outbound Windows TCP path. In the adapter's `src/bin/system/`,
`runtime.rs` passes the client stream to `Gateway::relay` and opens
the upstream through `Uplink::tcp` or `tcp_socket` in `uplink.rs`.
Wintun carries the client side. The management primitives in
`src/wfp_session/windows.rs` do not supply a production kernel callout.
The SSH account is non-elevated in session 0. No Discord desktop session
was tested. The transport observations do not identify a filtering device.

<a id="x64-media-path-controls"></a>
## Windows Discord · Same-client controls on the physical PC, December 14

20:35–20:44 via SSH. Temporary x64 test clients used only public assets
and their own TLS connections. Each series verified a stable interface
and a current public IPv4 peer per host. No zapret, winws, winws2,
WinDivert or WinDivert14. No driver activation, Geph route, installation
or changes to the user's network. Verified deletion of the Windows test
files and directories. No experiment below shipped.

**Does TLS resumption change the result?** An app-owned Rustls client
shared its in-memory configuration between connections to the same CDN
peer. Early data stayed off. On the first pair both handshakes were
full. On a second series the avatar and 160 px WebP verified at 1,268
and 6,114 bytes. The next connection negotiated TLS 1.3 with
`HandshakeKind::Resumed`. The client sent a single GET after the
handshake. It received 24,970 of 471,047 body bytes. The relay passed
on all 27,937 encrypted bytes read. No more bytes reached the reader
between 242 ms and 5,255 ms. A separate [record fragmentation](https://www.rfc-editor.org/rfc/rfc8446#section-5.1)
check kept the handshake bytes identical after reassembly. None of the
three fragment sizes delivered the file.

**Does the initial write pattern impose a universal cap?** The same
Rustls HTTP/1.1 client downloaded two public controls. Each connection
used the same direct copy loop after the first flight. Both controls
passed length and SHA-256 checks in all three cases.

| Response | Original | Reformatted records, one write | Existing media write schedule |
|---|---:|---:|---:|
| [GitHub](https://raw.githubusercontent.com/aiwaki/slipstream/81bf2dcea7e9fa840c2c0380650ffeb9585b31ab/docs/ROUTING_RESEARCH.md), 415,386 bytes | 643 ms | 380 ms | 455 ms |
| [cdnjs](https://cdnjs.cloudflare.com/ajax/libs/jquery/3.7.1/jquery.min.js), 87,533 bytes | 134 ms | 132 ms | 247 ms |

The initial cdnjs control rejected chunked encoding. The table uses
the second, test-only client which decoded chunks before hashing.
The Discord verifier still requires its original exact HTTP 200,
Content-Length and digest. These controls narrow the fault to specific
connections. They cannot identify which network element interrupts
delivery or prove every asset on either control host works.

**Did the per-socket MTU affect the receiving side?** The IP Helper
[SYN options](https://learn.microsoft.com/en-us/windows/win32/api/tcpestats/ns-tcpestats-tcp_estats_syn_opts_ros_v0)
reported an advertised MSS of 1,460 from Windows and 1,400 from the
peer. The values were unchanged even after `IP_USER_MTU` read back
1,280 on a fresh test socket. Winsock rejected `TCP_MAXSEG` with
10042. Neither case qualified for an HTTP request. The read-only
checks found collection disabled for the path, data, observed receive
and receive statistics. Never treat missing values as zero drops.
The current SSH account is non-elevated and non-interactive.

Local receipts are `result.log` under
`crates/slipstream-windows-adapter/target/dist/system-preview/media018/`
in `resumption-x64`, `warm-x64`, `uniform-x64`, `control-x64`, `cdnjs-x64`,
`metrics-x64` and `mss-x64`.

<a id="x64-media-late-close"></a>
## Windows Discord · Peer closes while the client starts TLS, December 14

20:29–20:34, physical x64 via SSH with zapret, winws, winws2, WinDivert
and WinDivert14 absent. No external Geph process, service or route was
changed. Windows returned five IPv4 addresses per asset host and no
IPv6 default route. On one `media.discordapp.net` peer, two separate
HTTPS connections delivered a verified 6,114-byte WebP in 239 ms and
only 23,608 of 471,047 PNG bytes.

The [TLS inspector](../crates/slipstream-windows-adapter/src/bin/system/tls.rs)
stops waiting for an upstream greeting as soon as the first client
byte arrives. Before this fix, a peer that closed **after** that byte
but **before** the rest of the hello could still become the upstream
for the request. The regression test confirmed a closed socket was
returned on the old code. The new handoff checks the socket without
waiting or consuming a pending reply. It runs only with a parsed host
and a speculative socket. A close after handoff is still possible.

Both host and native Windows passed 14 inspection tests. A separate
native fixture split the start of an app-owned TLS request and closed
a loopback peer between fragments. It confirmed the close before
releasing the rest of the hello. The old handoff returned the stale
socket, so the fixture stopped that leg before any send. The new one
discarded it. A single bound CDN connection then delivered the public
thumbnail with its expected length and SHA-256. This used a 32 KiB
in-memory stream and explicit synchronization. An earlier one-byte
stream also discarded the stale socket but the CDN header read failed.
Neither test observed a user session.

The normal release-mode single GET failed at 23,601 bytes. Both reads
of the TCP counters showed 29,219 encrypted bytes and no queued data.
The relay forwarded all 29,219. The stale socket explains a failure
before TLS completes. It cannot explain this mid-response stall.
No install. Temporary remote files were verified and removed.

Local logs under `crates/slipstream-windows-adapter/target/dist/system-preview/media018/`
include `alternate-x64/media-host.log`, `preconnect-x64/{before,after,native-preconnect,system-check,xwin-clippy}.log`,
`split-x64/split-image.log` and `split-sync-x64/split-image.log`.
System Preview SHA-256 was
`dcf4c4de311a65dbe7bc50bbec08f79a5b807e1f9f832074fc105096cadde1b7`.

<a id="x64-media-receive"></a>
## Windows Discord · Socket result during a stalled transfer, December 14

20:21–20:25, native x64 over SSH. The standard account could read the
receive statistics setting on the app's own CDN connection. Collection
was off. No reassembly or duplicate ACK counters were available. No
collection was enabled. The preflight found no zapret, winws, winws2,
WinDivert or WinDivert14. External Geph processes were left alone.

An upstream reset can appear as a short TLS stream at the in-memory
client. The [observer](../crates/slipstream-windows-adapter/src/bin/preview/relay/socket_observer.rs)
now records the socket read result before the reader is dropped.
Six native checks passed, including a real loopback reset, orderly close
and cancellation. Both preview targets passed strict cross-Clippy.

The normal single GET stopped at 24,482/471,047 body bytes. The last
read was at 224 ms. The local deadline fired after 5,013 ms without
HTTP progress. All 29,940 encrypted bytes read were forwarded.

A separate test build allowed 60 seconds of silence in the same early
partial record. Five simultaneous requests used one fresh connection
per distinct IPv4 address in a single validated answer, independent
sessions, the same uplink and the same public animation. No retries or
ranges. The five body counts were 23,601, 23,612, 23,633, 24,476 and
24,478. Last reads were at 227–353 ms. In all five cases, Windows still
reported an established socket, an empty readable queue, zero outstanding
sends and no read error or EOF when the local deadline ended the test.
All encrypted bytes read reached the client. This rules out a short
five-second pause for these samples. It does not locate the loss on
the path or establish that a server closed the connection.

Production timers were unchanged. Remote scratch files were removed.
Local evidence under `crates/slipstream-windows-adapter/target/dist/system-preview/media018/`
includes `estats-x64/estats.log`, `receive-x64/{native-observer,system-check,xwin-clippy}.log`
and `window-x64/late-transfer.log`.

<a id="x64-media-lifetime"></a>
## Windows Discord · Socket lifetime and incomplete images, December 14

20:01–20:17, physical x64 via SSH. No zapret, WinDivert or WinDivert14
registration or winws/2 process detected at the checks. The two existing
Geph processes were left alone. All test sessions used local routing.
No change to the interactive desktop, system routes, services or DNS.

Three failures reproduced in tests before the fixes.

| Symptom | Correction |
|---|---|
| An unsuccessful media response ended while the client kept writing. The relay reported a failure but still held the upstream socket. | Release both halves after delivering the last bytes and shutting down the client writer. A clean half-close still passed a trailing upload. |
| After the worker exited, a silent client acknowledged the FIN but never closed its own writer. No further write exposed the broken pipe. The stack kept the slot on the ten-minute idle budget. | Detect the closed worker channel in FIN-WAIT-2 with an empty send queue and use the existing 30-second cleanup interval. A live worker still received a trailing upload after 30 seconds. |
| The browser opened a backup socket after a refusal but chose the same failed address first on the next request. | Pass the failed candidate and the original preference ID back to learning. Exclude cancellation, the overall deadline and local permission errors. |

Native tests passed on the PC (37 preview, 28 system). The release build
of System Preview, SHA-256
`d8b298375006502817b2405b06563e3fdf178792c130fe7d10389409f9222f3a`,
still received only 24,472/471,047 body bytes. Windows reported 29,907
encrypted bytes at 239 ms and again at 5,248 ms. The relay forwarded all
of them. Both snapshots had zero queued and unacknowledged bytes. Edge
rendered 3/3 avatars in a fresh profile. Another fresh profile rendered
1/12 stickers. The active transfer reset mid-record after 20,961 bytes
at 4,248 ms. This was a reset, not the failed-EOF case above.

In an earlier instrumented run, 2/12 stickers rendered. Before the
browser closed, 31 bytes remained outstanding and retransmissions rose
from 31 bytes at 512 ms to 155 at 4,008 ms. No new data arrived beyond
19,872 bytes. This dates the send failure but cannot locate the loss.
It does not explain the separate single GET with no unacknowledged data.

Temporary controls did not qualify for either preview. An explicit local
reset after upstream failure still left ten failed thumbnails. HTTP/1.1
rendered 11/12 with one pending at 24 seconds. Three other initial record
layouts failed before HTTP. Slower reading delayed the stall. Changing
the socket ACK frequency and its paired control both stopped at 23,601
bytes. No test changed a Discord flag, retried a user's request or read
account data.

At 20:19 the same release-mode check stopped at 23,590/471,047 bytes.
The socket delivered 30,007 encrypted bytes. No new ones arrived in
5,003 ms. Read-only Windows counters on the sole IPv4 gateway adapter
reported zero receive/transmit errors and discards before, during and
after the request. Host-wide IPv4 discards were 1, 2 and 2, respectively.
The two control intervals were six seconds each. Background traffic
prevents attributing these drops or machine-wide TCP retries to Discord.
No packet capture was performed.

Local logs under `crates/slipstream-windows-adapter/target/dist/system-preview/media018/`
are in `boundary-x64/` (before/after tests, system and browser results, `uplink.log`,
remote hashes), `{flight,notify,webh1}-x64/render-stickers.log` and
`{records,ramp,ack}-x64/choice-run.log`. The remote files matched their
hashes before removal. No test browser profiles remained.

<a id="x64-media-browser"></a>
## Windows Discord · Browser and HTTP/2 on physical x64, December 14

19:35–19:49 local time, standard Windows account over SSH. Before and
after the network runs, Windows returned 1060 for zapret, WinDivert and
WinDivert14 and showed no winws or winws2 process. The two existing Geph
processes stayed running. Slipstream used local routes with Geph off.
No Wintun activation, DNS, interface or desktop account changes.

| Test | Result |
|---|---|
| Fresh Browser Preview profile, normal negotiation | 3/3 public avatars rendered. In a separate fresh profile 2/12 public sticker thumbnails rendered at 160 × 160, 10 still pending at exit after 24.68 s. |
| System Preview gateway, verified HTTP/2 client, same twelve WebPs | One connection completed 2/12. Six simultaneous connections with two requests each completed 12/12 in 306 ms. The client checked HTTP 200, stream end, declared size when present and WebP container length. |
| Full animation over HTTP/2 | HTTP 200, 15,398 body bytes. Incomplete. |
| Release-mode System Preview `--check-discord-media`, verified HTTP/1.1 | 23,590 of 471,047 bytes. The socket delivered 29,973 encrypted bytes, all forwarded. Zero queued or unacknowledged bytes at the five-second read deadline. |
| Two avatars and two 160 px WebPs on separate TLS connections | 4/4 matched SHA-256 in 279–310 ms. Full animation on the same gateway stalled at 23,601 bytes. |
| Direct HTTP/3 only, no HTTP proxy or TCP fallback | Control returned HTTP/3 200. The sticker connection timed out. |

Two retry defects reproduced locally. After failures on A, B and C,
six overlapping selections kept choosing A. Now they rotate A, B, C
twice, leaving the order of real failures intact. A previously preferred
address that failed to connect could also retain priority forever because
the relay only saw the fallback socket. The new connect feedback checks
the preference ID to protect concurrent progress. These changes apply
to future connections. Discord still chooses which requests share a
TLS session.

At 19:48 a second fresh browser profile reproduced 2/12 with passive
per-connection counters in a temporary test build. The busiest asset
socket stopped receiving at 244 ms. All 20,138 encrypted bytes reached
the browser, ending exactly at a TLS record boundary. At 24,164 ms
the receive count was unchanged, the queue was empty and no write
to the browser was pending. The connection had seen 1,576 reordered
bytes. At teardown 351 bytes were outstanding and 350 retransmitted.
Those final counters alone cannot date the send failure. Unlike the
large animation, this stall leaves no partial record for the read timer.
A complete record does not imply a complete response. A blanket timer
would also interrupt healthy idle connections.

Two additional experiments used the same local relay and public animation.
Changing only the Windows receive buffer to 4, 16 or 256 KiB yielded 25,841,
23,601 and 23,601 bytes. All three buffers were read back and no unread
bytes remained. In a separate pair the test client closed its own TLS
write side after sending one GET, while it kept reading. With immediate
shutdown, TCP reported zero outstanding bytes. With shutdown delayed
900 ms, the last data arrived at 247 ms. The final snapshot at 5,100 ms
showed 25 unacknowledged bytes, 96 retransmitted bytes and one timeout
episode. This was the client's own close, never an added write to a
Discord session. It shows that delivery can also fail in the other
direction after progress stops. The capture cannot locate the loss.

Native x64 passed 18 learning and observer checks, 20 system tests,
eight loopback relay regressions and one offline fixture check. The
new opt-in [browser test](TROUBLESHOOTING.md#windows-opens-discord-but-fails-to-load-stickers)
failed on incomplete rendering as intended. No desktop, voice or video
acceptance. The x64 release-mode diagnostic SHA-256 was
`0d63e23fa58294cd27ff8c40e07c46583c1011882bd944ed61dc6135d14791f0`.
Local evidence under `crates/slipstream-windows-adapter/target/dist/system-preview/media018/`
includes `choice-x64/{system-check,choice-run,h3,render-avatars,render-stickers}.log`
and `choice-run.log` in `h2-physical`, `sizes-x64` and `close-x64`.
The temporary clients used the production relay. The parallel HTTP/1.1
client used boxed futures after the first debug harness exhausted its
stack. It did not repeat the preceding peer comparison. The browser
counter report is in `render-x64/render-stickers.log`. At 19:48:35 the
verified SSH scratch files and directory were removed. The test account
had zero remaining preview profiles.

<a id="x64-sticker-reuse"></a>
## Windows Discord · Single download and connection reuse on x64, December 14

At 19:18 on the physical PC the [same binary](#x64-receive-counters)
received 23,589 of 471,047 bytes in a single GET. The standalone
`--save-discord-media` command fetched the [same public sticker](https://cdn.discordapp.com/stickers/781291131828699156.png)
in ranges. The 471,047-byte file matched SHA-256
`3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c`
on Windows and after transfer. PNG chunk CRCs passed. There were 25 frame
control chunks, matching the animation header, at 320 × 320 pixels.
Discord owns its encrypted requests. The explicit save does not repair
its downloads.

Two temporary clients used the production relay, verified Rustls HTTP/1.1,
one validated IPv4 peer per run and the original uplink. Each compared
returned ranges byte for byte with the verified file. For 8 KiB chunks the
order was shared then fresh at offset zero, fresh then shared at 262,144.
Each shared group stopped on its first failed request. Remaining requests
in that group never ran. Independent fresh connections completed all eight
parts in both runs at 19:25 and 19:27. At 19:28 the 4 KiB test used only
shared connections. No address or application data was logged.

| Request pattern | Starting offset | Complete responses before stall | Encrypted bytes received and forwarded | End condition |
|---|---:|---:|---:|---|
| One full GET at 19:27 | 0 | 0 (24,970 body bytes) | 30,270 | Relay deadline inside a TLS record |
| 8 KiB per GET at 19:27 | 0 | 2 | 24,568 | 10 s experiment deadline on third |
| 8 KiB per GET at 19:27 | 262,144 | 2 | 24,579 | 10 s experiment deadline on third |
| 4 KiB per GET at 19:28 | 0 | 3 | 22,028 | 10 s experiment deadline on fourth |
| 4 KiB per GET at 19:28 | 262,144 | 3 | 22,036 | 10 s experiment deadline on fourth |

The [observer](../crates/slipstream-windows-adapter/src/bin/preview/relay/socket_observer.rs)
now prints send counters from the two existing TCP_INFO snapshots. All
five rows showed zero unacknowledged bytes, retransmitted bytes, TCP
timeout episodes and unread bytes at both observations. This differs from
the [outstanding write on ARM64](#windows-discord-reused-connections-2026-12-13).
The failing request number varies with response size. These results rule
out a broken file offset as the sole explanation. They do not establish
a fixed byte limit, a server fault or where packets stopped arriving.

All commands ran as a standard user over local SSH. Test binaries matched
their SHA-256 before execution. External Geph processes were present
and untouched. The test clients used local sockets with Geph disabled.
No zapret, WinDivert or WinDivert14 service or winws/2 process was found
before or after. No adapter was activated or route changed. No Discord
account, desktop UI, voice or video was tested.

Native x64 tests passed for reporting, loopback delivery, rejecting
incomplete or corrupt media and draining a paused receiver. Strict x64
Clippy passed for both previews and tests. Local evidence under
`crates/slipstream-windows-adapter/target/dist/system-preview/media018/`
includes `native-socket/x64-{checks,transfer}.log`, `reuse-x64/compare.log`,
`tcp-progress/{SHA256SUMS,tests.log,trial.log,xwin-clippy.log}` and
`smaller-x64/compare.log`. The two temporary clients are local experiments.

<a id="x64-receive-counters"></a>
## Windows Discord · Receive counters on physical x64, December 14

At 18:40 local time, PowerShell 7 on the physical PC verified the SHA-256
of `native-socket/x20.zip` as
`547b86d221d528640e801da0719bb73c7cc2cf57216a44b4fbf18faca3db730d`.
The local wrapper in `Desktop\w20` verified the x64 System Preview EXE
against `1457fbd8c0ad123a9826457297723015456971e10a29d34aedb78b5a56c2749a`.
Preflight reported 116 IPv4 prefixes, native x64, Geph off. Before
and after the request, checks found no zapret service, WinDivert or
WinDivert14 driver service, or winws/2 process. No elevation, Wintun
activation, routing changes or Discord account needed.

One `--check-discord-media` request used the local gateway and the public
animation. The [observer](../crates/slipstream-windows-adapter/src/bin/preview/relay/socket_observer.rs)
samples the upstream socket after successful reads and before dropping
the reader. Times start at reader creation. The last two samples cover
the encrypted TCP stream, including TLS overhead.

| Point | Elapsed | [BytesIn](https://learn.microsoft.com/en-us/windows/win32/api/mstcpip/ns-mstcpip-tcp_info_v0) | Unread | Receive window | Receive buffer | Reordered |
|---|---:|---:|---:|---:|---:|---:|
| Last nonempty read | 241 ms | 29,062 | 0 | 65,535 | 65,535 | 0 |
| Reader exit | 5,259 ms | 29,062 | 0 | 65,535 | 65,535 | 0 |

Slipstream read 29,062 bytes and completed writes for all 29,062 to the
in-memory client. The client received 23,589 of 471,047 HTTP body bytes
and reported a partial TLS record with no HTTP progress for 5,017 ms.
Exit code 1. The relay's own deadline fired while awaiting more data.
The client then observed EOF. The socket did not return a timeout.
These observations rule out a backlog in the relay at the point of
failure. They cannot distinguish a remote pause, path loss or filtering.
This check does not exercise Discord Desktop or the adapter. Compare the
[earlier Wintun trial](#x64-wintun-media) separately.

Only the single fixture check collects these counters. The regular relay
and Wintun trial distinguish the local deadline and a timeout returned by
the socket without collecting snapshots. No timers or routes changed.
Host tests passed for the relay (37, four skipped) and media verifier (10).
Strict x64 Clippy passed for both previews and the test targets. The
Windows-only loopback test was compiled but not executed. The ARM64
system binary passed cross-checking. Local test artifacts live under
`target/dist/system-preview/media018/native-socket/` in the adapter crate.

<a id="x64-wintun-media"></a>
## Windows Discord · Wintun on the physical x64 PC, December 14

The [earlier x64 relay failures](#x64-no-reference) used in-memory clients.
In System Preview, Wintun carries packets between Windows and
[`Stack`](../crates/slipstream-windows-adapter/src/bin/system/stack.rs).
[`Gateway::relay`](../crates/slipstream-windows-adapter/src/bin/system/runtime.rs)
opens a separate Windows socket bound to the original interface and source.
Changing only the adapter leaves this upstream connection in place. The
previous 24,354-byte Wintun result was on ARM64 in Parallels.

[`--trial-discord-media`](../crates/slipstream-windows-adapter/src/bin/system/runtime/wintun_media.rs)
uses the real Windows TCP client, packet loop, local Discord policy and
upstream socket. It resolves one CDN address, adds only its /32 and makes
two independent HTTPS GETs. The 471,047-byte animation runs first and
the 1,268-byte default avatar second. Both need status 200, exact framing,
length and SHA-256. A successful small image cannot qualify the animation.
The upstream TLS counters cover the whole trial. The trial does not open
Discord, inspect its sessions or establish whether a chat renders.

At 18:06 in Windows App, the physical PC reported native x64, Geph off,
116 available prefixes and no route change. The preflight found no
`zapret`, `WinDivert`, `WinDivert14`, `winws` or `winws2`. PowerShell 7
verified the local test ZIP against SHA-256
`7d990c7afbdc56f4ab08fb90c95e3377f11fe3382f6bc3746b21329db28a5395`.
The local wrapper verified the System Preview EXE against
`500c3324ce3651db3bff26dfa29c011b6117b8d9923f1147167e786739d134d6`.
Use the .NET hash implementation in this wrapper because Windows PowerShell
could not resolve `Get-FileHash` in the first attempt. The standard preview
ZIP has no wrapper. Preflight alone neither activates Wintun nor transfers
either fixture.

The local release build used `system-preview` alone. All 70 system tests
passed on the build host, plus three packaging tests. The optional
`packet-check` configuration passed 76 tests on the host. Strict x64
Clippy covered the executable and test targets. ARM64 passed a cross-check.
Local evidence is under `target/dist/system-preview/media018/tun18/` in
the Windows adapter crate. The verified PC directory is `Desktop\w19`.

**18:16 PC time, native x64, same network.** An unelevated invocation
stopped at the administrator check before any route change. One elevated
`Trial.cmd` ran the actual Wintun test. The EXE hash matched and both
service snapshots found no zapret, WinDivert, WinDivert14 or winws/2.
The trial reported `TCP 2 local 2 Discord 2 Geph 0` for one CDN IPv4
address. It removed its adapter and verified the original IPv4 routes
before reporting exit code 1.

| Independent request | Elapsed | HTTP body | Outcome |
|---|---:|---:|---|
| Animated sticker | 5,350 ms | 23,240 / 471,047 bytes | UnexpectedEof, partial TLS record, no HTTP progress for 5,012 ms |
| Default avatar | 363 ms | 1,268 / 1,268 bytes | SHA-256 matched |

Across the two requests the relay counted one upstream TLS record timeout
and zero partial upstream EOFs. The client saw EOF after a stall consistent
with the [five-second read timer](DECISIONS.md#2026-12-14--windows-discord-media-read-timeout).
The counters in [the relay](../crates/slipstream-windows-adapter/src/bin/preview/relay.rs)
distinguish a timed-out upstream read from a failed write to the client.
They do not identify what stopped the bytes arriving. The current Wintun
path reproduces the earlier relay symptom on physical x64. Keep the
adapter and investigate the independent outbound connection. This run
does not establish a fixed size limit or test Discord's desktop UI.

<a id="alt11-windows"></a>
## Windows Discord · What the working ALT11 comparison establishes

December 14, 2026. [Implementation and acceptance plan](ROADMAP.md#windows-discord-media).

### Identify the reference

Matched the archived x64 `winws.exe`, WinDivert DLL, driver and Cygwin DLL
byte for byte between [Flowseal 1.9.6](https://github.com/Flowseal/zapret-discord-youtube/releases/tag/1.9.6)
and [zapret v72.9](https://github.com/bol-van/zapret/releases/tag/v72.9).
The earlier [PC checks](#windows-discord-isolated-x64-check-2026-12-14)
matched the executable and driver digests. The [installer](https://github.com/Flowseal/zapret-discord-youtube/blob/1.9.6/service.bat#L318-L324)
stores the profile name separately from the launch parameters. The
[smoke check](../scripts/windows-preview/system-smoke.ps1#L36-L52)
reads the label and service status. Neither proves which rule handled a
specific connection. Keep user service arguments and traffic out of logs.

Compared the archives pinned by [the lab](../scripts/windows-preview/prepare_packet_check.py)
with the tagged sources. The three C files below match v72.9 exactly.
ALT11, the domain list and service script match 1.9.6 after line ending
normalization. In the local lab `v72.9.zip` is the matched source and
`upstream.zip` contains v72.13. The latter has the same `nfq/desync.c`
and the same [TLS record boundary check](https://github.com/bol-van/zapret/blob/v72.13/nfq/protocol.c#L480-L491).
[Flowseal 2.0.0](https://github.com/Flowseal/zapret-discord-youtube/releases/tag/2.0.0)
uses a different engine. Treat it as a separate comparison.

<a id="alt11-pc-files"></a>
### Physical Windows x64 via Windows App, December 14 at 15:16 and 15:27 local

Read-only comparison of the six files on disk against the pinned Flowseal
1.9.6 ZIP. Checked SHA-256 locally. No files or service settings changed.

| Files in the reference folder | Comparison |
|---|---|
| `general (ALT11).bat`, `lists/ipset-all.txt`, `lists/ipset-exclude.txt`, `lists/list-exclude.txt`, `lists/list-google.txt` | All five matched byte for byte |
| `lists/list-general.txt` | Different. No match among the 14 [published revisions](https://github.com/Flowseal/zapret-discord-youtube/commits/main/lists/list-general.txt) checked through `f6e7223721`, with LF or CRLF and with or without a final newline |

The second read-only check in the RDP session confirmed both parent
domains (`discordapp.com`, `discordapp.net`) as lines in `list-general.txt`.
Neither full host (`cdn.discordapp.com`, `media.discordapp.net`) was a
separate line. None of the four names appeared as lines in `list-exclude.txt`
or `list-google.txt`. The two `-user` files checked were absent. This
rules out missing parent entries on disk at check time. It does not show
which rules ran during the [earlier paired transfer](#windows-discord-physical-pc-2026-12-13).

Windows reported x64. Both zapret and WinDivert were running. No Windows
Sandbox executable or package, Hyper-V management service or `Get-VM`
command was visible. The standard VirtualBox and VMware Workstation paths
were absent. A reported hypervisor alone does not establish an available
isolated guest. No lab driver or new executable ran on this PC.

### Where the paths diverge

| Stage | What the source does | Consequence for this test |
|---|---|---|
| Windows I/O | [winws](https://github.com/bol-van/zapret/blob/v72.9/nfq/nfqws.c#L596-L658) receives individual network packets through [WinDivert](https://reqrypt.org/windivert-doc.html), processes them and acts on the verdict. | [Slipstream](../crates/slipstream-windows-adapter/src/bin/system/runtime.rs) receives traffic via the virtual adapter, then opens a separate upstream TCP socket. Windows determines how its writes become packets. |
| Selection | [Profile matching](https://github.com/bol-van/zapret/blob/v72.9/nfq/desync.c#L228-L304) takes the first match. [ALT11](https://github.com/Flowseal/zapret-discord-youtube/blob/1.9.6/general%20%28ALT11%29.bat#L16-L23) has distinct domain and IP selectors on lines 20 and 22 with the same TLS actions. | Both parents are in the [stock general list](https://github.com/Flowseal/zapret-discord-youtube/blob/1.9.6/lists/list-general.txt#L34-L35). The [PC copy](#alt11-pc-files) differs. The IP list matched the archive and contains only a documentation address. |
| TLS | [Connection tracking](https://github.com/bol-van/zapret/blob/v72.9/nfq/desync.c#L1541-L1665) can assemble TCP data for the first TLS record. [TLSFindExt](https://github.com/bol-van/zapret/blob/v72.9/nfq/protocol.c#L480-L491) limits its search to that record. | TCP segmentation and TLS record boundaries are different. [Our framing](../crates/slipstream-windows-adapter/src/bin/preview/records.rs#L11-L49) splits the opening handshake across TLS records before it reaches the upstream socket. |
| Processing | The reference profile combines a synthetic first flight and packet-level splitting. [The implementation](https://github.com/bol-van/zapret/blob/v72.9/nfq/desync.c#L1961-L2046) operates on individual packets. | A stream write schedule cannot establish equivalence. The [isolated check](../crates/slipstream-windows-adapter/src/bin/system/packet_check.rs#L120-L184) uses one reserved socket and an unchanged handshake. The child readiness message proves initialization only. |
| Voice | [UDP classification](https://github.com/bol-van/zapret/blob/v72.9/nfq/desync.c#L3066-L3075) recognizes Discord discovery and STUN separately. | A successful TCP sticker transfer cannot qualify a voice session or a live stream. |

### What we reproduced offline

At `c31d9dd89`, all seven TLS processing options in the
[isolated reference](../crates/slipstream-windows-adapter/src/bin/system/packet_check.rs#L87-L104)
matched both ALT11 rules above after normalizing paths. The binary
fixture in the archive also matched the [pinned digest](../crates/slipstream-windows-adapter/src/bin/system/packet_check/stage.rs#L45-L47).
The reference replaces service-wide selection with one test connection.
It can test whether the combined actions suffice for the sticker. A pass
cannot identify which individual action mattered or show that the
ordinary relay has the same behavior.

Rechecked all ten synthetic Rustls samples in `media018/parser-check/`.
For each host, concatenating the handshake fragments gave byte-identical
messages across all five layouts. The fixture uses the same `first_record`
function as 43936a80f. The original host extraction results were 2/2 on
untouched messages, 0/6 on the three current layouts and 2/2 with the
complete name in the first record. This proves loss of the name in this
parser. It does not prove which rule ran on the PC. The last layout also
[stalled on its own](#windows-discord-physical-pc-2026-12-13).

Checked rule eligibility against the stock 1.9.6 lists for a fresh
TCP/443 connection with no cached name and a public unicast IPv4 peer
outside the exclusions and placeholder IP list. With
[suffix matching](https://github.com/bol-van/zapret/blob/v72.9/nfq/hostlist.c#L173-L202),
line 20 qualifies for both untouched samples and both complete-name
controls. Line 19 matches neither domain. None of the six current samples
expose a name to that parser. The profile keeps the
[default](https://github.com/bol-van/zapret/blob/v72.9/nfq/params.c#L227)
[missing-name guard](https://github.com/bol-van/zapret/blob/v72.9/nfq/desync.c#L1603-L1608).
See `media018/parser-check/alt11-eligibility.json` for the static comparison.
Runtime lists, cached names and actual rule selection on the PC remain unknown.

The [paired test](../crates/slipstream-windows-adapter/src/bin/system/runtime.rs#L415-L449)
with zapret active verified 471,047 bytes on the unchanged branch and
24,473 bytes on the relay branch. Both came from one CDN peer using the
same client. The branches also differ in write timing and deadlines.
The [isolated x64 experiment](#windows-discord-isolated-x64-check-2026-12-14)
never ran on the PC because WinDivert remained registered. It has no
transfer result. Do not equate any of these with a standalone pass.

### Single-response timing on Windows ARM64

Disposable clients based on 43936a80f. Each series fixed the CDN peer,
verified TLS and requested the whole public APNG over fresh connections
on the bridged uplink. No user login, installed reference, Geph or
adapter activation. All ten requests reached HTTP 200. None completed.

| HTTP/1.1 trial | Flush to first byte | First byte to last body progress | Bytes |
|---|---:|---:|---:|
| Default A | 79 ms | 7 ms | 23,601 |
| Wait 10 s after TLS | 74 ms | 8 ms | 23,110 |
| TLS 1.2 | 53 ms | 17 ms | 22,221 |
| TLS 1.3 | 103 ms | 4 ms | 24,480 |
| [Alternate initial record version](https://www.rfc-editor.org/rfc/rfc8446#section-5.1) | 79 ms | 4 ms | 23,634 |
| Default B | 163 ms | 3 ms | 20,513 |

All six stalled before the relay's three-second partial-record timeout.
Changing only the test client's [HTTP/2 stream window](https://www.rfc-editor.org/rfc/rfc9113#section-6.9.2)
yielded 19,472 bytes twice with the default 65,535 and 16,384 bytes
each with 8,192 and 4,096. The smaller windows stopped on complete
record boundaries and reached the client's five-second data deadline.
Zero record timeouts cannot establish a full response. No transport
change shipped. See `clock-tls/guest.log`, `credit-h2/guest.log` and
`credit-h2/cleanup.log` under `crates/slipstream-windows-adapter/target/dist/system-preview/media018/`.

<a id="ordered-media"></a>
### Ordered Windows controls, 2026-12-14

The [series runner](../crates/slipstream-windows-adapter/src/bin/system/media_series.rs)
pins one validated IPv4 peer per invocation. Each leg starts a new TCP
connection, TLS client and relay session. Transfer timing starts after TCP connect.
The address may differ between invocations. Route checks bracket each leg.
The ordinary preview needs no reference binaries or driver activation.

| Bridged Windows 11 ARM64 | Control | Slipstream |
|---|---|---|
| A then B | TLS reset 10054 at 4,378 ms | 23,612/471,047 bytes at 3,266 ms, read timeout inside a TLS record |
| B then A | TLS reset 10054 at 4,330 ms | 23,589/471,047 bytes at 18,060 ms, overall check deadline |

Both orders failed with exit 1. Only the first run confirms an incomplete
TLS record. The longer wait in the other run yielded no complete file.
No evidence yet for C. The ordinary packager rejected the actual x64 lab
executable. No external service, Geph, test adapter or route before or
after. Removed guest scratch files and suspended the VM. Local logs and
hashes are in `crates/slipstream-windows-adapter/target/dist/system-preview/media018/same-peer/{trial4.log,sha256.txt}`.

<a id="media-record-resume"></a>
### Windows Discord media read timeout, December 14

At 15:58 local on the physical Windows x64 PC via Windows App, repeated
the [December 13 comparison](#windows-discord-physical-pc-2026-12-13)
with the **old** `Pair.cmd` and its pinned `8616338d…` executable. The
unchanged Rustls control verified 471,047 bytes and SHA-256. The relay
received 23,589 HTTP body bytes, down from 24,473 in the previous pair.
Both legs used the same peer within each pair. The service reported
Running before and after the test, Geph was off and no routes changed.
This reproduces the symptom with the external service present. That
binary did not report the last read time or record state.

The [relay test](../crates/slipstream-windows-adapter/src/bin/preview/relay/tests.rs)
inserts a 3.5 s pause into 29 synthetic TLS records. The sender then
resumes on the same connection. Counts here are **wire bytes**, including
record headers. The body cut is a chosen test input. It cannot be mapped
directly to the HTTP body count on the PC.

| Pause position | Original three-second timer | With media allowance |
|---|---:|---:|
| At a record boundary | 475,281 | 475,281 |
| Two bytes into the next header | 16,391 | 475,281 |
| Inside the next payload | 24,473 | 475,281 |

The [shared relay](../crates/slipstream-windows-adapter/src/bin/preview/relay.rs)
now allows a five-second read gap inside an early, incomplete media
record after 16 KiB in completed records. The test checks the entire
byte sequence. Permanent stalls still expire and an idle connection
between records survives. In a separate [in-memory TCP test](../crates/slipstream-windows-adapter/src/bin/system/stack/tests.rs),
after a client FIN, backpressure and a dropped final segment, all
471,047 synthetic bytes arrived exactly once. No Wintun or CDN was
involved in either test. A [15 s wait on ARM64](#windows-discord-upstream-reads-2026-12-13)
also stalled. If the x64 read now simply expires after five seconds,
investigate the missing upstream data instead of increasing the timeout.

A second test used actual TLS 1.3 over two loopback sockets on macOS.
The client verified a temporary localhost certificate without installing
it. Both runs passed opaque traffic through `Session::relay_tls` with
the CDN policy and independent builds of `c03117566` and `698306c89`.
The HTTP server used the saved APNG whose SHA-256 matches the public
sticker fixture. It deliberately completed records for 23,589 body bytes
before pausing at different offsets in the next encrypted record. This
value was an input to the test. It is not evidence that the actual CDN
paused for this duration.

| Version | Pause position and duration | HTTP body | Client elapsed | Relay result |
|---|---|---:|---:|---|
| Before | 4,096 bytes into record, 3.5 s | 23,589 | 3.011 s | Read timeout |
| After | 4,096 bytes into record, 3.5 s | 471,047 | 3.517 s | SHA-256 verified by client |
| After | Two bytes into header, 3.5 s | 471,047 | 3.511 s | SHA-256 verified by client |
| After | At boundary, 5.7 s | 471,047 | 5.715 s | SHA-256 verified by client |
| After | 4,096 bytes into record, 5.7 s | 23,589 | 5.011 s | Read timeout |

All five relays returned to zero active connections. Local fixture and
receipts in `record-delay/full-tls/{fixture.py,result.json}`. The two
source trees require separate Cargo target directories. Reusing the
same target initially produced identical test binaries. Discarded those
before measuring and checked that only the second isolated binary
listed the new media test.

Host tests passed 65 in each preview plus the separate 12 s deadline
case. Three live browser tests remained skipped. Both previews passed
strict x64 cross-Clippy. Receipts in
`crates/slipstream-windows-adapter/target/dist/system-preview/media018/record-delay/`
include `before.log`, `*-tests.log`, `general-gap.log` and `sha256.txt`.
Checked the ZIPs, x64 executable and private helper's embedded pin.
At 15:58 RDP accepted input but File Explorer still offered no file
paste. The [four-request build](#x64-both-orders) superseded this package
before the next physical PC test.

| File in the record-delay directory | SHA-256 |
|---|---|
| `zip/Slipstream-System-Preview-x64.zip` | `d37cbb2531930f91bbd7dc4360caa243889c9dffd05b32e2da9520b385b1ff3e` |
| `Slipstream-Media-PC-x64/Slipstream-Media-x64.zip` (private comparison) | `3c8b48d99e5bf5dd9ac9366c05734ddca46123ddd287bb9e5ebd160f369d7f94` |
| `Check.exe` (private ZIP only) | `2c0bd6d72061190e5754b15254395e69b45a538f93b6f8669d3816a6feeaf5ab` |
| `slipstream-windows-system.exe` (both) | `12027c7f58adbdf409c04041863159960d6f4a657882032e140bd7125db5dcd7` |

<a id="x64-both-orders"></a>
### Windows x64 sticker comparison, December 14, 2026

At 16:30 local on the physical PC via Windows App, preflight reported
native x64, 116 IPv4 prefixes and Geph off. One
`--compare-discord-media --both-orders` run used a single validated CDN
address. Each row used a fresh connection. Elapsed time excludes TCP setup.

| Order | Elapsed | HTTP body bytes | Result | No HTTP progress |
|---|---:|---:|---|---:|
| 1. Control | 316 ms | 471,047 | SHA-256 verified | — |
| 2. Relay | 5,270 ms | 23,633 | Upstream read timeout | 5,015 ms |
| 3. Relay | 5,253 ms | 23,623 | Upstream read timeout | 5,016 ms |
| 4. Control | 234 ms | 471,047 | SHA-256 verified | — |

Both relay reads timed out inside a TLS record. The test client saw
`UnexpectedEof` while reading the HTTP body and reported a partial TLS
record. The five-second allowance did not restore either transfer.
Both zapret and WinDivert reported Running before and after the test.
No services, settings or routes changed. This leaves standalone operation
and Discord Desktop unverified.

The PC saved `Desktop\s1214\Slipstream-1797247802931.txt`. Before launch,
the transferred `s1214.zip` and extracted `Check.exe` matched the hashes
in `media018/both-orders/sha256.txt` for
`Slipstream-Media-PC-x64/Slipstream-Media-x64.zip` and
`slipstream-media-check.exe` respectively.

<a id="x64-relay-isolation"></a>
### Physical Windows x64, same relay in all six requests, December 14 at 16:36

The [preceding control](#x64-both-orders) uses Tokio's bidirectional copy,
so it also changed the I/O loops. A temporary native x64 test instead
kept the same Slipstream upload and download loops, socket options,
read deadlines and HTTPS verifier in all six requests. It selected a
single CDN address and checked the uplink before and after each request.
Only the first TLS record and its write schedule varied. The middle two
rows each preserved the original record byte for byte.

| First client record | First pass | Reverse pass |
|---|---|---|
| Current relay | 23,634 bytes, 5,267 ms | 23,273 bytes, 5,267 ms |
| Original, existing header pause | TLS EOF at 4,167 ms | TLS EOF at 4,155 ms |
| Original, one write without pause | 471,047 bytes, SHA-256 verified in 277 ms | 471,047 bytes, SHA-256 verified in 354 ms |

Both short replies stopped inside a record with 5,010 and 5,014 ms of
silence measured by the HTTP client. The relay can deliver the whole
file. Preserving the record alone did not suffice. The external zapret
and WinDivert services were running before and after. This comparison
cannot attribute the result to a service rule or establish standalone
success. The one-write control stays out of normal local routing.

PC report `Desktop\d1214\Media-1797248176171.txt`. Local fixture under
`media018/relay-isolation/`, including `prepare.py` and `src/trial.rs`.
Checked the ZIP and extracted binary on both machines before launch.
The helper takes no arguments and only requests the fixed public sticker.
It did not install a driver, open a listener or change Windows routes.

| Private artifact | SHA-256 |
|---|---|
| `d1214.zip` | `7920f78035976de675271e4237e9dd28aa36a4e3f1e57ecc01f7c3c8b1c700cc` |
| `Check.exe` | `b9f4edd648508423672d716d41a13afa5b503c1d1616d6f7c4b2bd9b777fb317` |

<a id="x64-no-reference"></a>
### Physical Windows x64 after the reference stopped, December 14, 2026

On the same PC via Windows App, PowerShell reported no service named
`zapret` or `WinDivert` and no process named `winws` or `winws2` before
and after the tests. These snapshots did not check `WinDivert14` or the
device object. The diagnostic programs changed no services or routes.
Both EXE hashes matched the earlier runs. Each series fixed one CDN
address, but the two series and the earlier runs resolved independently.

| Local time and order | First occurrence | Second occurrence |
|---|---|---|
| 17:14 relay, positions 1 and 6 | 23,590 bytes in 5,266 ms | 24,576 bytes in 5,250 ms |
| Original record with pause, 2 and 5 | TLS EOF at 4,143 ms | TLS EOF at 4,154 ms |
| Original record without pause, 3 and 4 | TLS EOF at 4,022 ms | TLS EOF at 4,053 ms |
| 17:17 direct control, positions 1 and 4 | TLS reset at 4,033 ms | TLS reset at 4,039 ms |
| Relay, 2 and 3 | 23,601 bytes in 5,256 ms | 23,601 bytes in 5,253 ms |

The second preflight confirmed native x64 and Geph off. In all four
relay attempts the upstream read timed out inside a TLS record. The
client reported a partial record and 5,014, 5,011, 5,011 and 5,013 ms
without HTTP body progress. The two direct sockets reported
`ConnectionReset` during TLS. The [no-pause result](#x64-relay-isolation)
did not survive the change in conditions. Dropping the pause or using
a plain connection is therefore insufficient. These measurements do
not identify who reset the direct connection or why the relay stalled.
No transfer verified the 471,047-byte file. Neither run exercised the
desktop app, system adapter or isolated reference.

| PC report | Rechecked executable SHA-256 |
|---|---|
| `Desktop\d1214\Media-1797250492159.txt` | `b9f4edd648508423672d716d41a13afa5b503c1d1616d6f7c4b2bd9b777fb317` |
| `Desktop\s1214\Slipstream-1797250618194.txt` | `07d083ed646580813466f1e5ee37e69c545ddbcb33a0a23dc73e01a85a6dfaf3` |

The PC's earlier `Test14` EXE still matched [the morning archive](#windows-discord-isolated-x64-check-2026-12-14).
It predates the read-only conflict check. Its earlier refusal to start
was a result from the wrapper while WinDivert was registered.

At 17:35 the same PC ran `Check17.exe --check-driver-conflicts` without
elevation. The service manager reported no driver under either name
(`WinDivert`, `WinDivert14`) and no active zapret. The device check also
passed. This snapshot cannot establish device state during earlier
transfers. The check did not start a driver or request the sticker.
Repeat the checks at activation. The isolated comparison remains open.

The private ZIP contained only the diagnostic from `bafa3b6a7`. Windows
verified both hashes. The original Test14 executable remains in place.
Seven series tests passed and the ordinary packager rejected the
experimental executable. See `media018/pc-x64-recheck/{comparison,verification}.log`.

| Private artifact on the PC | SHA-256 |
|---|---|
| `Desktop\x17.zip` | `d5c4eea5b4194e1d8fe1ea4782c7eab85e653802969b127d0637be8a559aca22` |
| `Test14\Check17.exe` | `db065b6af29a61a9083e2a153e961f6d997c4098e262816c445dbf02229f3dbd` |

The separate packaged sticker check previously missed an active
`WinDivert14` driver. A simulated run incorrectly accepted a full file
in that state. It now checks both driver names before and after the
request. All 22 offline cases passed, including a driver active at
entry, a late activation and a stopped registration disappearing.

<a id="media-timeout-close-order"></a>
### An immediate retry after an incomplete record, December 14

After a client FIN, the download pump can own the last handle to the
client connection. A read timeout dropped that handle before the relay
reported the failed peer. In [the regression test](../crates/slipstream-windows-adapter/src/bin/preview/relay/tests.rs),
`media_retry_on_close_observes_a_mid_record_timeout` ranks two peers at
the moment the client stream drops. With a preferred server A, the old
code still ranked A first. The [relay](../crates/slipstream-windows-adapter/src/bin/preview/relay.rs)
now lends the writer to the pump and retains ownership through failure
reporting. The order changes to B, A before the client handle drops.
Explicit EOF still shuts down the writer after recording a confirmed
short response. Neither path retries a request on the client's behalf.

The second check used two TLS 1.3 servers on macOS loopback and the
saved public APNG. A paused for 5.7 seconds inside a TLS record after
23,589 complete HTTP body bytes. B served the whole file. The client
sent one GET, closed its write half and read until close. On close the
test captured the next ranking, then waited for the client to issue a
fresh GET on a new connection. Both attempts shared one relay session.

| Build | First body | Next body | Record timeouts |
|---|---|---|---|
| `0b35f77f` | A, 23,589 bytes | A, 23,589 bytes | 2 |
| Writer held through feedback | A, 23,589 bytes | B, 471,047 bytes, SHA-256 verified | 1 |

This proves recovery for that ordering when a healthy second address
exists. The test deliberately chose the cut and scheduled an immediate
retry. It does not show that the Discord client chose this ordering or
that another CDN address works on the [physical PC](#x64-relay-isolation).
The original interruption and one-request success remain open.

Receipts under `media018/record-close-order/` include `seeded.log`,
`after.log`, `fixture.py`, `immediate.rs`, `result.json` and `pack.log`.
The locally built x64 System Preview ZIP has SHA-256
`3939de9ae9454874e229b8e340638daf5aab51a4d5ea131d761fc7cb3927bd79`.

<a id="media-fin-first-byte"></a>
### A silent server after client FIN, December 14

The [relay](../crates/slipstream-windows-adapter/src/bin/preview/relay.rs)
used one flag for an orderly end of the upload and a client read error.
When the server received the request after a clean client FIN and sent
nothing, the relay counted the first-byte timeout but ignored it when
ranking addresses.

The [loopback test](../crates/slipstream-windows-adapter/src/bin/preview/relay/tests.rs)
`media_silent_peer_after_client_fin_loses_preference` starts with a preferred
address. The client sends one request, closes its write half and waits.
The server reads through FIN and holds its write half open. Before the
fix the preferred address stayed first after 5,003 ms. After the fix the
other candidate ranked first after 5,000 ms. A client-side read error
still leaves the ranking alone. The relay never replays the request.

Host logs in `media018/fin-timeout/{before,after,host,idle}.log`.
This concerns **zero** reply bytes. The [partial sticker](#x64-relay-isolation)
had already received HTTP data, so it remains a separate issue.

<a id="media-tcp-open"></a>
### Windows media TCP opens, December 14

In [the gateway](../crates/slipstream-windows-adapter/src/bin/system/runtime.rs),
the branch for an original address ranked first dropped a connection on
the first TCP refusal. A local regression test injected this refusal and
got `ConnectionRefused` despite a second validated candidate. With
[the fix](../crates/slipstream-windows-adapter/src/bin/system/tcp_open.rs)
the test opened the second socket on loopback and delivered one message.
Tests also cover a successful first open, a missing alternate, a failed
bind, both opens failing and address eligibility.

In the ordinary ordered comparison a failed TCP open now reports the time
spent connecting and allows the other leg to run against the same address.
The pair still fails. Tests cover both orders and both error positions.
This only concerns failures before TLS. The physical x64 relay received
24,473 body bytes, so it had already crossed this point. No evidence that
the new TCP open logic fixes that interruption.

Preflight now labels the [verified architecture](#native-windows-host)
as native x64, native ARM64 or emulated x64. The label alone cannot
identify the physical PC. The two host test configurations passed
64 and 70 tests respectively (`system-preview`, `packet-check`).
Strict x64 cross-Clippy passed for both. Checked the ZIP's CRC, x64 PE
header and byte equality with the release executable. Local receipts in
`crates/slipstream-windows-adapter/target/dist/system-preview/media018/tcp-open/`.

| Ordinary x64 candidate | SHA-256 |
|---|---|
| `zip/Slipstream-System-Preview-x64.zip` | `495ed7318050e3faf84eb7ac57e124c2db94d2a19e20d2f6e498dcfa870a06a7` |
| `slipstream-windows-system.exe` | `0cde50dc1889d4d1f1bed09ad265e69669ef3b4019f73cd7afc252cb0535b0e8` |

At 15:35–15:38 local, Windows App showed earlier terminal output in
the paste preview. Cancelled before execution. No new sample or ZIP
transfer in that attempt. No changes to services, routes or Discord.

At 15:45 the active PC session was still visible but macOS returned
`−10005 noWindowsAvailable` for input. No new measurement. The private
diagnostic ZIP `Slipstream-PC-x64/Slipstream-Media-x64.zip` in the same
local directory has SHA-256
`fa2fbde8d07809a2e082ea404d18364f79c8c6b33096e4d9b87c264f0cb022ca`.
It contains the unchanged ordinary files in `app/` and a separate
`Check.exe` built from `report-src/`. Extract before running. The helper
checks the EXE digest and native x64 preflight, runs both orders and
writes one new local text report. Three host tests and x64 Clippy passed.
A host fixture with a test digest recorded a partial AB followed by full
BA as a failure and rejected a changed executable. No Windows run yet.
The regular preview ZIP still contains no launcher.

<a id="media-deadlines"></a>
### Client progress at a stalled read, 2026-12-14

The [public sticker check](../crates/slipstream-windows-adapter/src/bin/system/media_check.rs)
reports the record state at the test TLS client and time since it received
the validated headers or the last body bytes. The counter sees only bytes
read by this client. It cannot say which network component stopped delivery.
No user traffic instrumentation, policy changes or shorter idle timers.

| Windows 11 ARM64, bridged | Body bytes of 471,047 | Time since last HTTP progress |
|---|---:|---:|
| A then B, relay | 23,262 | 3,069 ms |
| B then A, relay | 23,623 | 3,044 ms |
| Native ARM64 through the ordinary gateway | 23,601 | 3,150 ms |
| Emulated x64 through the ordinary gateway | 23,601 | 3,067 ms |

All four reported an incomplete TLS record at the client and a relay read
timeout inside a record. Both unmodified controls reset during TLS. The
18 s result above did not recur. Keep its original classification. The
standalone checks each resolved independently. Neither involved the
desktop app, a driver or Geph. Windows temporarily held the x64 image
after exit. A separate cleanup verified zero related processes, removed
only that run's scratch folder and confirmed the clean network baseline.
The VM returned to suspended. Local receipts in
`crates/slipstream-windows-adapter/target/dist/system-preview/media018/media-deadlines/`
include `trial.log`, `standalone.log`, `cleanup.log` and `sha256.txt`.

<a id="native-windows-host"></a>
### Windows x64 emulation and driver eligibility, 2026-12-14

The emulated x64 package previously printed the same preflight success
as native ARM64. The old check discarded the host type returned by
[IsWow64Process2](https://learn.microsoft.com/en-us/windows/win32/api/wow64apiset/nf-wow64apiset-iswow64process2).
The diagnostic can transfer data under [x64 emulation](https://learn.microsoft.com/en-us/windows/arm/apps-on-arm-x86-emulation)
even when its driver does not match the host. This affects test eligibility
and does not explain the incomplete transfer on native ARM64.

On the ARM64 guest, the new ARM64 package passed preflight and the x64
package reported diagnostics only. The x64 lab's read-only driver check
refused before checking services. Both builds passed the architecture
test. No driver activation, installation or site requests in this run.
Local results and archive hashes in
`crates/slipstream-windows-adapter/target/dist/system-preview/media018/native-arch/{trial.log,sha256.txt}`.

## Windows EOF before a retry, 2026-12-14

The client can see EOF and immediately start another connection while the
old upload is still open. On the old path a cancelled relay counted the
partial response but skipped address feedback. A loopback TCP server sent
six bytes of an incomplete TLS record and closed its write half. The next
peer selection still put that server first, even though a second candidate
was available.

Record a confirmed partial or empty response once, before notifying the
client. Leave the upload open. The retry selected the other address on
both failures. A complete record preserved the original order. Client
cancellation alone never qualified. The two-FIN regression confirmed a
single failure and a single switch.

Host relay tests passed 34 with four live tests skipped. Seven focused
tests passed on Windows ARM64 and seven under x64 emulation. Both new ZIPs
passed offline preflight. The independent ARM64 sticker check timed out
inside a TLS record at 23,590 of 471,047 bytes. No upstream EOF in that
transfer. No reference service, Geph, adapter activation or route changes.
Local evidence in `crates/slipstream-windows-adapter/target/dist/system-preview/media018/confirmed-eof/`
includes `red.log`, `green.log`, `windows.log`, `cleanup.log` and `zip/SHA256SUMS`.

## Windows Discord HTTP/2 reuse, 2026-12-14

The same Windows client fetched the twelve public 160 px WebPs from
`Test-SlipstreamDiscordThumbnails`. A temporary native ARM64 program used
Rustls with normal certificate verification, negotiated h2, and issued
the public requests through the System Preview gateway. It checked the
status, end of stream, declared length when present and WebP container
length. No login, persistent cache, adapter activation, Geph, host proxy,
winws, zapret or WinDivert. There was no interactive Windows user, so
these are transfer results only. The client never decoded the images.

The final pair used one Slipstream session, the same bridged uplink and
one IPv4 address from the CDN's current answer. The fixture restricted
peer selection to that address and checked every connected peer. Both
arms submitted all twelve requests concurrently.

| HTTP/2 connections | Streams per connection | Complete bodies | Last result |
|---:|---:|---:|---:|
| 6 | 2 | 12/12 | 338 ms |
| 1 | 12 | 2/12 | 3,377 ms, timeout inside a TLS record |

All seven connections used the Discord local path. The six successful
clients returned after consuming their bodies and cancelled the relay
without waiting for a peer FIN. The earlier unpinned pool comparison
rejected peer changes and was excluded. A separate serial check on one
connection logged two complete responses before its ten-second deadline.
The aggregate for that arm was lost at cancellation. The two per-response
events remain in the log. Reusing one connection two streams at a time
also returned just two complete bodies. A single full PNG over h2 stopped
at 19,472 of 471,047 bytes.

Lower concurrency alone did not recover the transfers. The test owns its
HTTP/2 client and chooses the connection pool. Slipstream cannot assign
streams from Discord's existing encrypted connection to fresh sockets.
No new protocol setting, connection limit or application retry shipped.
Keep the single large sticker and the real desktop picker as distinct gates.
Local evidence in `media018/h2-grid/` includes `pool-receipt.log`,
`pool-windows.txt`, `arm64-native.log`, `reuse-native.log` and the test source.

## Windows pending reply on upload failure, 2026-12-14

On a reused connection, an upstream write error cancelled the other
half of `try_join!` while it was delivering a buffered response. A
128-byte client pipe reproduced the loss. Only 129 of the 1,029 bytes
reached the reader. Retain the pending write and its original deadline,
finish that buffer once and return the upstream error. Do not start
another read, replay an upload or promote a failed address.

The regression also puts 16 complete records before the pending reply.
The last write crosses 256 KiB. All 262,869 bytes arrived in order,
one upload error was counted and the healthy parallel peer remained
preferred. The focused host relay suite passed 30 tests with four live
tests skipped. Nine Windows release tests passed natively on ARM64 and
nine under x64 emulation. The emulated executable was initially busy
during removal. Verified its digest and confirmed cleanup separately.

The new unsigned ARM64 System Preview ZIP passed preflight. Its
`--check-discord-media` command stopped at 23,240 of 471,047 bytes
inside an upstream TLS record. This single GET still fails before any
client-side drain could help. No adapter or route was activated.
Local evidence in `crates/slipstream-windows-adapter/target/dist/system-preview/media018/relay-drain/`
includes `red.log`, `red-hint.log`, `green-relay.log`,
`{arm64,x64}-windows.log`, `cleanup.log`, `arm64-product-vm.log` and
the two uninstalled test ZIPs in `zip/`.

Follow-up after `793b34b63`. Cancelling a blocked drain erased the already
confirmed upstream error and skipped address feedback. The regression
observed zero upload errors. Finish accounting before draining so the
error and one strategy switch survive cancellation. Distinguish an
upstream shutdown error following a clean client FIN from a client read
failure. The client can still read after FIN.

Focused host relay tests passed 34 with four live tests skipped. Native
ARM64 and emulated x64 passed 10 each. The new ARM64 package passed
preflight and timed out inside a TLS record at 23,623/471,047. Receipts in
`media018/relay-final/` include `red.log`, `green.log`,
`{arm64,x64}-windows.log` and `arm64-product-vm.log`.

## Windows Discord socket controls, 2026-12-14

Separate native ARM64 diagnostics in the bridged Windows guest, with
fresh connections, one public sticker, the same IPv4 peer per comparison
and verified TLS. No external service, Geph, host forwarding, HTTP ranges,
driver activation or global network changes.

| Test | Body bytes of 471,047 |
|---|---:|
| Current TCP socket | 23,589 |
| Timestamps confirmed by socket readback and MSS change | 24,470 |
| Send the GET three seconds after TLS | 22,254 |
| ConnectEx control | 22,254 |
| TCP Fast Open enabled on the socket, two connections | 24,620 and 23,623 |

In the first three trials Windows reported zero retransmitted outbound
bytes. Four of five socket retransmission variants failed before HTTP.
The fifth stalled at 23,590 bytes. ConnectEx accepted the initial writes
with TCP Fast Open enabled. That alone cannot confirm peer support.
Both full initial writes timed out before validated response headers.
No experimental setting was added to the product. Local receipts in
`media018/socket-delivery/arm64.log` and `media018/fast-connect/readback-vm.log`.

## Windows standalone media, 2026-12-14

Used a temporary build of the local relay from `586b3eb1d` on native
Windows 11 ARM64 in bridged mode. Checked for zapret, winws, winws2,
WinDivert, Geph and preview adapters and routes before and after the
test. No matches. No host proxy, login, driver activation or HTTP ranges.
Each trial used an independent Rustls client for the same public sticker,
one validated IPv4 peer, the same uplink and the full SHA-256 verifier.
Only the way the initial handshake was written varied.

| First flight | Result |
|---|---|
| Current local relay | 23,612 of 471,047 bytes |
| Single TLS record, two or three writes | Both failed during TLS |
| Two TLS records, one write or separate writes | Both failed during TLS |
| Two TLS records, first header sent separately | 24,609 of 471,047 bytes |

Both interrupted bodies timed out inside a TLS record. The observations
do not establish a fixed byte limit. No variant qualified. These trials
tested the relay without an active system adapter or Discord Desktop.
Removed the guest scratch directory, confirmed zero remaining test
processes and restored the suspended VM. Local evidence under
`crates/slipstream-windows-adapter/target/dist/system-preview/media018/`
includes `independent/{guest,restored}.log` and the temporary test source.

The x64 lab now has a read-only `--check-driver-conflicts` mode. It uses
the same service and device checks before Wintun, elevation checks or DNS.
The active experiment repeats the checks before staging and driver creation.
The guest tested the no-conflict path under x64 emulation. The physical PC
used the earlier wrapper, so the new executable's refusal there is untested.
The normal build rejects that command. The package builder also rejects
winws and winws2 executable names in ASCII or UTF-16LE. It accepted the
previous normal x64 and ARM64 inputs and refused the real experimental x64
executable. See `driver-conflicts/{archive-check,package-after,clippy}.log`.

## Windows TCP shutdown, 2026-12-14

The in-memory TCP stack reproduced three failures without external traffic.
These affect system mode. The same-peer CDN comparison does not traverse
this stack, so the results do not explain its upstream timeout.

| Sequence | Before | Verified behavior |
|---|---|---|
| Relay drops after queuing a reply, then the client writes again | A broken upload pipe reset the socket before delivery | All 32,768 queued bytes arrive. An empty failed connection still resets. |
| Client sends data and FIN, then the relay closes its write half behind a full pipe | The final ACK discarded 8,192 of 40,960 bytes | The stack drains the entire client tail before the last ACK can remove the socket. |
| Client resets while the server is silent | The TCP entry vanished but its worker stayed occupied | The exact worker exits. A second connection to the same destination still delivers bytes. |

Worker lifetime follows the individual stack entry. A single FIN leaves
the other direction live. After both FINs the existing worker has up to
30 seconds to flush buffered data. A reset or idle expiry cancels it,
including an expired connection whose worker has not started yet.
The relay also preserves a confirmed empty or mid-record EOF when the
consumer exits before the upload finishes. An EOF on a complete record
boundary alone cannot establish that the HTTP object arrived intact.

Local receipts in `crates/slipstream-windows-adapter/target/dist/system-preview/media018/`
include `lifecycle/red2.log`, `lifecycle/red-empty.log`, `eof/red.log`,
`lifecycle/system-final.log`, `lifecycle/tests.log` (browser suite) and
`lifecycle/guest.log`. Format and host, x64 and ARM64 Clippy passed.
On Windows 11 ARM64 each architecture passed 11 stack and 3 relay
tests using in-memory streams, including a synthetic 471,047-byte
transfer with a stalled reader. No public sticker, adapter activation
or desktop session was part of those tests.

## Windows Discord isolated x64 check, 2026-12-14

The x64 winws, WinDivert DLL, driver and Cygwin DLL in the pinned
[zapret v72.9](https://github.com/bol-van/zapret/releases/tag/v72.9)
and [Flowseal 1.9.6](https://github.com/Flowseal/zapret-discord-youtube/releases/tag/1.9.6)
archives matched byte for byte. Only the 664-byte fixture comes from
the latter alone. Archive pins and extraction checks are in
[`prepare_packet_check.py`](../scripts/windows-preview/prepare_packet_check.py).

On the physical PC, PowerShell 7 reported SHA-256
`affb4f69d2ea302a7abccd5325d81826e140ddae014f1e070bc4a6c0dd555188`
for `zapret-discord-youtube\bin\winws.exe` at 00:47 local on December 14.
This matches the pinned x64 binary. It does not prove a match for every
installed dependency or runtime rule. At 00:48 both the reference service
and WinDivert were running. An existing driver registration prevents
this standalone check even if the driver is idle.

The experiment keeps the test client's TLS handshake intact. It covers
one reserved local socket and the selected public CDN peer. The child
must report readiness before the TCP connection. The app checks both
endpoints and the full response digest. Reaching the first response
byte or loading the driver alone cannot pass the test. The CLI, child
and service guards are separate from normal desktop routing.

An x64 stand-in on the ARM64 Windows guest passed the job and exit tests
without loading a driver. The first run exposed delayed image release.
The second left no test processes or directories. Windows reported a
valid driver signature. Later changes added cancellation during waits,
rechecking child exit and checking driver absence even after a stop error.
Follow-up tests on Windows 11 ARM64 exercised the x64 stand-in again,
including the child exit check and cancellation of pending work.
Driver stop and removal remain untested.
Windows [marks a service for deletion](https://learn.microsoft.com/en-us/windows/win32/api/winsvc/nf-winsvc-deleteservice)
before it disappears. Forced process termination remains unqualified.

Windows App returned an unspecified error copying an earlier ZIP alone.
Copying a folder containing the rebuilt ZIP worked. PowerShell 7 on the
physical PC verified the same ZIP and executable SHA-256 as on the Mac.
The driver signature was valid.

At 11:53 local the approved wrapper briefly stopped only the reference
service. WinDivert remained running in 12 checks spaced 250 ms apart.
The wrapper skipped the executable from `3c88e4911` and restored zapret
in its cleanup block. Both services reported Running. No driver was
started, stopped or removed by the test. The registered driver's file
matched the diagnostic pin, SHA-256
`8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2`.
Matching files do not establish ownership.

At 11:56 with zapret running, curl fetched the public sticker in
0.363391 s (HTTP 200, exit 0, 471,047 bytes, SHA-256
`3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c`).
This verifies the restored reference only. The standalone experiment
has no download result. Repeating the service stop on this PC cannot
establish a clean baseline while the driver registration remains.

| Private artifact | SHA-256 |
|---|---|
| `Slipstream-Check-14-x64.zip` | `48137c6b4855698e1456d3939509c7029f9e74b9c5f9f62d0c552c74e1db3107` |
| Diagnostic executable | `34a1ef1cad23e271d6788829aa5fa6d0a97e2a4c578978d01c37661d4f728005` |
| Ordinary x64 preview ZIP | `94437433b5c586dfc4938155606885cf0be379b31dc1cee18adfe929cc99b147` |

Local receipts in `crates/slipstream-windows-adapter/target/dist/system-preview/media018/packet-check/`
include `guest2.log`, `tests.log`, `python.log`, `check.log`, `build.log`
and `clean-build.log`. Only the internal ZIP under `standalone-test/`
contains the lab dependencies. The release packager also checks a
stable marker because the optimized PE may split a command-line string.

For the offline Windows test, use the x64 `packet-check` test executable
with the verified `packet-lab` folder next to it in a disposable guest.
Run `--ignored --exact packet_check::stage::stage_and_release_verified_files_without_activation`.
This exercised the production file and signature checks with the five
dependencies from the transferred ZIP, explicit cleanup and cleanup on drop.
A changed last file with the same length failed after four copies. The
guest had zero staging directories before and after the test. No bundled
program was run and no network driver was loaded by these checks.
Receipts are in `media018/stage-check/{guest,child-guest}.log`. The x64
runtime passed strict Clippy. An additional strict Windows test-target
check still reports 27 existing dead-code warnings because the test
binary excludes the runtime. No new warnings against the saved build.

## Windows Discord write failures after progress, 2026-12-13

The relay recorded upstream write errors only during the first TLS flight.
On a loopback TCP pair, two complete records (32,778 bytes) followed by
a broken upstream write produced `Progress`. The failed peer stayed first.
The relay now records both the first write timeout and later upstream write
errors. The same test demoted that peer after 32,778 bytes and withdrew its
live preference after 262,224 bytes. A client read reset at 262,224 bytes
left the preference intact. No client data was replayed.

On the same Windows 11 ARM64 uplink, a fresh Edge profile using default
protocol negotiation still decoded 2/12 public WebPs through the updated
gateway. Six connections reached the fixture. The last connection delivered
19,363 encrypted bytes, then ended with an upstream read error. The relay
counted zero upload errors. This run cannot be explained by the write bug.
The local fixture did not activate an adapter or change browser settings.

The physical PC had no default IPv6 route. The folder included
`General-BF` labels and only a February 23 report in the test results
directory. A filename cannot establish the active service profile. The
offline comparison tests now accept bounded `General-BF` labels and reject
paths, newlines and unrelated prefixes. No service state was changed.

Local evidence in `crates/slipstream-windows-adapter/target/dist/system-preview/media018/write/`
includes `before.log`, `after.log`, `host.log`, `write-native.log`,
`smoke.log` and `edge/production-default.{txt,log}`.

## Windows Discord reused connections, 2026-12-13

The loopback relay delivered all seven synthetic records matching the
earlier WebP payload sizes (37,547 bytes including record headers), both
on one stream and on separate streams. This passed on macOS and native
Windows 11 ARM64. The real CDN comparison used the same Windows uplink,
one IPv4 address from the current answer and verified TLS with HTTP/1.1.
The first three WebPs completed. The fourth write completed locally, but
no response byte arrived in seven seconds. When that WebP went first it
completed (7,146 bytes) and a different request stalled. Each of the
seven files arrived intact when requested on a fresh connection.

On a further controlled transfer, Windows
[TCP_INFO_v0](https://learn.microsoft.com/en-us/windows/win32/api/mstcpip/ns-mstcpip-tcp_info_v0)
showed 134 bytes in flight from 0.88 s to 11.72 s after connect.
Retransmitted bytes rose from 134 to 804. Received bytes stayed at
22,841 and the receive window stayed open at 65,535. This was silence
between records, so the existing partial-record timer did not apply.
The OS saw no acknowledgement for that write. This cannot identify
where data or acknowledgements were lost.

With the per-socket retransmission limit, Windows reported an upstream
failure in time for curl to open a new connection on three reused GETs.
Those completed in 4.39–4.43 s. Slipstream never retried a request.
The native socket test verified that five seconds of idle time still
allowed a reply. All counts below are individual trials, not rates.

| Public WebP comparison | Previous | Four-second TCP_MAXRT |
|---|---:|---:|
| Schannel, 7 sequential compressed requests | 6/7 | 6/7 |
| Schannel, 12 sequential identity requests | 8/12 | 11/12 in the experiment, 9/12 in the final relay |
| Edge, default protocol negotiation | 2/12 | 2/12 |
| Edge, HTTP/2 disabled for this test only | 12/12 | 12/12 |

Each Edge cell used a fresh profile and a separate loopback gateway.
Excluded the earlier shared-gateway run because one arm reached its
15-connection fixture cap. The default Edge result still fails. A
partial response can fail even with every request byte acknowledged.
The packaged animation check still timed out inside a record at
23,612/471,047 on ARM64 and 20,896/471,047 on emulated x64.
No Wintun activation, Geph, Windows service changes or Discord account.

Evidence under `crates/slipstream-windows-adapter/target/dist/system-preview/media018/reuse/`
includes `series.log`, `socket.log`, `pair/`, `grid/`, `edge-fair/`,
`final-grid/`, `win-final.log`, `packaged-*.log` and `zip/SHA256SUMS`.

## Windows Discord parallel downloads, 2026-12-13

The physical PC had multiple profiles on its Desktop. The user normally
runs a service. At inspection time a Windows service search for `zap` and
process search for `winws` showed no matches. On the physical PC,
Service Control Manager returned 1060 (no installed service with that
name) for each of `zapret`, `WinDivert` and `WinDivert14`. This does
not rule out another name or a portable process. The active profile
and its ability to finish the public APNG remain unconfirmed. The
[upstream 2.0.0 change](https://github.com/Flowseal/zapret-discord-youtube/releases/tag/2.0.0)
uses winws2, but the [service installer](https://github.com/Flowseal/zapret-discord-youtube/blob/2.0.0/service.bat#L310-L313)
still names the service `zapret`. Slipstream's Windows relay has no
bundled winws binary to upgrade. No third-party service was run or changed.

Two local failures were reproducible without the CDN. A partial TLS
record could cross the progress threshold with 80 bytes still missing.
Only complete records now contribute to learning. A delayed failure on
the same peer and strategy ticket could also revoke a newer concurrent
transfer's hint. The owner can still revoke its own hint, and a short
failed transfer without a hint still reports failure. Neither fix explains
the earlier stall below the 32 KiB terminal progress threshold.

On the same uplink the final Windows 11 preflights passed. Windows curl
timed out before HTTP. The independent single GET checks failed as follows.

| Windows 11 client | Body received out of 471,047 bytes | First reported failure |
|---|---:|---|
| ARM64 | 23,262 | Upstream read timed out inside a TLS record |
| Emulated x64 | 23,589 | Overall check deadline |

The total deadline now preserves body progress after validated headers.
The byte count excludes headers and ciphertext. Neither the affected
network component nor a successful independent desktop path is established.
Evidence under `crates/slipstream-windows-adapter/target/dist/system-preview/media018/parallel/`
includes `before.log`, `after.log`, `native-tests.log`, `compare-tests.log`,
`final/arm-comparison.log`, `final/x64-check.log` and `final/zip/SHA256SUMS`.

The local, unsigned `final/Slipstream-Compare-x64.zip` at 560f29715
(SHA-256 `eb1994e86009927c30c6e9546573b4532e7a62134753cec10aff897169942f06`)
includes a separate `Compare.cmd` for the physical PC. The Windows 11 VM
test verified that it writes one report and returns failure for partial
data (23,590 bytes, service absent). See `final/pc-compare.log`. The
physical PC's older Check.cmd does not record service state.

## Windows Discord explicit image save, 2026-12-13

Kept the current connection. On Wi-Fi five tests preserving the original
TLS record failed to complete the handshake. Seven other record/write
layouts returned HTTP 200 but stalled between 14,051 and 20,524 bytes.
Changing receive pacing also failed. An independent HTTP/3 client
received zero UDP replies from the CDN and a full response from the
control. The earlier packet counter sum of 25 was not invariant in
these observations. These results do not identify the upstream component.

An independent 16 KiB range sometimes stalled. The [public sticker](https://cdn.discordapp.com/stickers/781291131828699156.png)
completed with 8 KiB ranges over Wi-Fi in 8.20 s. The separate
`--save-discord-media` command now uses this technique for requests
it owns. Both commands entered the same local Windows gateway.

| Windows 11 on the same connection | Ordinary single response | Explicit public save |
|---|---|---|
| ARM64 | 23,601/471,047 in the initial comparison | 471,047 in 6.836 s in final ZIP |
| x64 under ARM64 emulation, final ZIP | 23,251/471,047, upstream record timeout, exit 1 | 471,047 in 7.531 s |

PowerShell verified the animation independently against SHA-256
`3e8aec79eb0b30189b134dda40c227b64eb18cc0663e70dd9057c11885eebf4c`.
Windows decoded a 320×320 image and the 256×256 default avatar PNG.
The WebP with `?size=160` was 6,114 bytes with matching digests across
architectures. No visual animation, desktop picker, voice or video test.
No new trial, account, tunnel or Windows route changes. Removed the test
folders, verified zero preview processes or adapters and suspended the VM.

Under `crates/slipstream-windows-adapter/target/dist/system-preview/media018/recovery/`
see `trial-arm64-both.log` (initial), `trial-arm64-final.log`,
`trial-x64-both.log` and `zip/SHA256SUMS`. The two final archives
contain binaries with SHA-256 prefixes `b8de99dedef3` and `74e2460e2861`.
The sibling `direct-control/` folder holds the Wi-Fi measurements.

A separate regression test showed that an upstream reset between complete
TLS records after client FIN could leave a failed address preferred.
The relay now treats the upstream read error as a failure while a client
write failure remains neutral. This does not explain the mid-record stall.
Slipstream cannot issue byte ranges inside Discord's encrypted stream.

## Windows Discord physical PC, 2026-12-13

The follow-up x64 comparison used two independent Rustls requests on the
same validated IPv4 peer and uplink. At 23:16 with the reference service
running, the control verified SHA-256 for 471,047 bytes. The local relay
received 24,473 bytes. This removes the client library and peer choice as
necessary explanations for that difference. Framing, write timing and
relay deadlines still differed. The diagnostic executable was
`8616338d2bbe003ab61c70af8786e9e1a134c03f5573dc99dcc690bd2c9646ad`.

The service directory identified the wrapper as 1.9.6. Its
[ALT11 configuration](https://github.com/Flowseal/zapret-discord-youtube/blob/1.9.6/general%20%28ALT11%29.bat)
uses a [list covering both media domains](https://github.com/Flowseal/zapret-discord-youtube/blob/1.9.6/lists/list-general.txt).
This identifies the profile, not the source revision of the installed binary.
The [upstream reader](https://github.com/bol-van/zapret/blob/5fa754d03113d290e6ce30dc9d0d08aa9d481612/nfq/protocol.c#L480-L491)
limits extension parsing to the first TLS record, even with multiple records
in the buffer. Tested its `TLSHelloExtractHost` with partial input allowed
on fresh Rustls ClientHellos for both media hosts. It found both names in
the originals and when splitting after the name. It found neither with
Slipstream's 5, 16 or 64 byte initial fragments. This establishes a parser
compatibility issue. It does not identify the cause of the transfer cutoff.

On Windows 11 ARM64 without the reference service, both single-record
write splits (first byte and final byte) failed during TLS. A record split
after the name with the existing header pause received 23,601 of 471,047
bytes. Without that pause it failed during TLS. Do not add a retry on
the strength of parser recognition alone. The Windows preview operates
on an upstream TCP stream. It cannot reproduce the packet operations of
the reference program just by changing record boundaries.

The final packaged ARM64 comparison recorded an upstream timeout inside
a record at 24,959 bytes and a control reset (10054). A further x64
layout test was blocked before execution. The original ZIP SHA-256
started with `efcb9064` and the copy in Windows App with `c2469d1c`.
Discarded the mismatched copy. No inference about the cause of the
mismatch or the new layout on physical Windows. Guest cleanup verified
zero test processes, preview adapters or temporary lab and pair folders.

Local evidence under `crates/slipstream-windows-adapter/target/dist/system-preview/media018/`
includes `parser-check/result.log`, `pair-final/{arm64,x64}.log`,
`tail-lab/arm64-result.log` and `name-lab/arm64-result.log`.

After the user started the reference service, repeated the same
`Check.cmd` on the same PC. The second report next to the first is
`Slipstream-result-20261213-225113-037.txt`. Service status before and
after was Running, registry profile label `general (ALT11)`. The process
was `winws`. Neither the label nor the executable name proves the version.

| Public sticker with the reference service running | Observed result |
|---|---|
| Windows curl | HTTP 200, 471,047 bytes, SHA-256 verified, exit 0 |
| Slipstream local check | 23,623 of 471,047 bytes, upstream read timeout inside a TLS record, exit 1 |

This rules out a blanket inability to download this file over the link.
It does not isolate a particular TLS setting, CDN peer or network device.
The user-controlled service was left running.

Ran the standalone x64 build from `9750e8a62` on a physical Windows PC
via Windows App. Compared the SHA-256 of the transferred archive, launcher
and executable with the build outputs before running `Check.cmd`. The
executable hash was `26fa0d7582fdf60859ce3ddc82d36919b4b5f9ef53fe8c6b86c1eea78e0f40c8`.
The original report is `Slipstream-result-20261213-202753-593.txt` under
`Desktop\Slipstream-Check-x64` on that PC.

| Same public Discord APNG, expected 471,047 bytes | One request per client |
|---|---|
| Windows curl, IPv4, no HTTP proxy | Timed out at 15 s, exit 28, no HTTP status or body |
| Slipstream `--check-discord-media`, local gateway | HTTP 200, 23,601 bytes, upstream read timed out inside a TLS record, exit 1 |

The second request passed the status and length checks before the read
stalled. Its byte count matches one of the [earlier controls](#windows-discord-same-uplink-comparison-2026-12-13).
The failure can occur outside Parallels and without Wintun. Neither the
specific network component nor a fixed byte limit is established. The
clients use different TLS stacks and the comparison did not hold the CDN
peer constant. The user wants recovery on the existing connection.
No Geph, driver installation, routing changes, Discord login,
picker, call or stream was part of this test.

## Windows Discord same uplink comparison, 2026-12-13

The [public APNG](https://cdn.discordapp.com/stickers/781291131828699156.png)
is 471,047 bytes. On the original bridged connection the staged ARM64
0.1.8 executable (`61ebe05560580d70113a23ff8bda379693694e2e21aec15fa8d0859ef18402b8`)
still stopped at 24,474 and 23,590 bytes. Two unrelated HTTP/1.1 GETs
in the same guest completed (415,386 bytes from GitHub matching the
checked-in file and 87,533 bytes from cdnjs). Direct Schannel to the
sticker timed out before HTTP. No Geph, Wintun activation or Mac relay.

A temporary ARM64 harness selected one public IPv4 endpoint in the
current answer, verified the local source stayed the same and opened a
fresh connection for each request. The client, certificate verification,
request, relay and first strategy stayed the same. The interface-bound
socket delivered 24,472 bytes and the OS-selected socket delivered
23,601. Windows per-connection extended counters were disabled and left
alone. Keep interface binding in the product to prevent route recapture.

On the Mac a separate test socket explicitly used Wi-Fi instead of the
default tunnel. The same Rustls check and relay against the same peer
also stopped at 23,601 bytes. An independent OpenSSL client without the
Slipstream relay timed out during an ordinary handshake. With the same
initial TLS record layout and timing as the Windows test it received
HTTP 200 and then stalled. Varying how many writes carried the same GET
changed how much of the file arrived.

| Mac control | TCP packets sent | TCP packets received | Body bytes |
|---|---:|---:|---:|
| Rustls through the test relay | 3 | 22 | 23,601 |
| OpenSSL, one request write | 5 | 20 | 19,505 |
| OpenSSL, three writes | 8 | 17 | 15,387 |
| OpenSSL, six writes | 10 | 15 | 13,529 |

These are macOS `TCP_CONNECTION_INFO` counters, not a packet capture
or a Windows packet count. One separate 60-second OpenSSL observation
stayed at 5 sent, 20 received and 19,494 body bytes. The consistent sum
of 25 on this path suggests a connection-level limit. It does not identify
the party responsible. The [native GitHub run](#windows-discord-independent-x64-comparison-2026-12-13)
used another network and OS. The remaining control is to keep the same
Windows VM and binary and change only the Internet connection.

The local diagnostic build reported a timeout reading an unfinished
upstream TLS record at 24,476 bytes. This explains the client EOF on
that run. No timeout or policy change restored the missing bytes.
Do not treat working HTTP ranges in a separate client as a desktop fix.

## Windows Discord independent x64 comparison, 2026-12-13

[Run 49119310901, attempt 1](https://github.com/aiwaki/slipstream/actions/runs/49119310901/job/151096723272)
built source `555a1b48461db4c4582ca5c9f4802a019df28081` on native
`windows-2022` image `20261207.389.1`. The Wintun lifecycle job was
skipped. Preflight found 116 prefixes with Geph disabled and left routes
unchanged. The rebuilt x64 executable SHA-256 was
`fe224187c9793203776ac78a11dbe0ab4d8807739895a4cddc1f77e32952db95`.

| Public sticker check | Result |
|---|---|
| Direct Schannel | HTTP 200, curl exit 0, 471,047 bytes, SHA-256 matched |
| Packaged Rustls client through the local gateway | 471,047 bytes, SHA-256 matched, local route confirmed |

This rules out a fixed 24 KiB limit in every Windows relay transfer.
The [Parallels failures](#windows-discord-socket-counters-2026-12-13)
remain unexplained. The runner used a different OS, build and uplink.
To isolate the network, keep the same VM and installed ARM64 binary
and change only its uplink. No desktop picker, voice or video ran in CI.

## Windows Discord socket counters, 2026-12-13

Windows 11 ARM64 had one active physical interface, one default IPv4
route and no default IPv6 route. No active System Preview, Mac forwarding,
Geph or changes to network preferences. The [public animation](https://cdn.discordapp.com/stickers/781291131828699156.png)
is the same fixture used in the earlier range comparison.

* One direct Schannel GET with `Accept-Encoding: identity` received no
  HTTP response within 12 seconds. The same request through the local
  Windows gateway got HTTP 200 and 24,959 of 471,047 bytes. The SHA-256
  matched that prefix of the complete file. No Range or redirect.
* The 160-pixel WebP finished in 0.35 s, 6,114 bytes. Its response
  advertised HTTP/3. In separate clean Edge profiles requesting the full
  PNG over HTTP/3, both the CDN and media origin returned a browser
  network error. No browser flags retained.
* A disposable instrumented build used the same gateway with the
  final peer preference logic. It received 23,633 correct body bytes.
  Windows [TCP_INFO](https://learn.microsoft.com/en-us/windows/win32/winsock/sio-tcp-info)
  reported 29,340 inbound bytes on the upstream socket at 266 ms
  and again at 3,276 ms. Slipstream read and relayed all 29,340.
  At both observations the unread queue was empty, the advertised
  receive window was 65,535 and the reorder counter was zero. One
  upstream timeout inside a TLS record and no client delivery error.
  The counters cover encrypted bytes. No packet capture or payload
  logging. This identifies the boundary, not the cause outside the socket.
* The packaged `--check-discord-media` command uses a separate Rustls
  client over an in-memory stream into the same System Preview gateway.
  It never opens a listening port. On ARM64 it rejected the truncated
  response at 23,623 bytes in 3.55 seconds with exit code 1. The x64
  package under Windows ARM emulation rejected a 24,479-byte prefix in
  3.83 seconds. Both offline preflight checks passed. This test
  exercises the actual gateway without a Discord login or route changes.
  It cannot establish picker rendering, Wintun behavior or voice quality.

Two separate races reproduced offline. A failed speculative connection
could discard the host hint before the delayed client sent a byte.
And a parallel download that crossed 256 KiB could remain preferred after
failing, depending on when another address failed. The fixes cover
both orders of progress, multiple generation changes and concurrent
transfers on the same address. Neither explains the short single GET.

## Windows Discord gateway and sticker thumbnails, 2026-12-13

The desktop client remained on its loading screen during a 90-second
ARM64 System Preview trial with the temporary
[`--disable-http2` option](https://www.electronjs.org/docs/latest/api/command-line-switches/#--disable-http2).
The signed desktop process had the switch. HTTPS and both STUN checks
passed and the network baseline was restored. The picker was unreachable.
After the trial the client reported that it had timed out waiting for
the gateway greeting. That message alone cannot explain the earlier stall.

Compared fresh, Windows-only connections through the same gateway code
and original uplink to `gateway.discord.gg`. Validated TLS, the WebSocket
upgrade and [Hello](https://docs.discord.com/developers/events/gateway)
(opcode 10 with a positive heartbeat interval), then disconnected. No
Identify, account data or application messages. With the previous first
mode, Schannel received no server bytes in three attempts. Waiting 100 ms
after the TLS record header, as on the updater, yielded three Hellos in
three attempts. A fresh Edge WebSocket received Hello with either mode.
This only measures connection setup.

The normal signed client, with no switches, started at 18:24:17 local
time under 0.1.7. Its log reported a connection and sending Identify at
18:25:13. Another gateway connection started close to teardown. There
was no confirmed session READY and the client still showed the loading
screen after the trial. HTTPS, both STUN checks and cleanup passed.
The later Hello timeouts were outside the trial.

With the same unmodified client still running and a fresh 0.1.7
trial, routes were active at 18:31:03. The first new gateway attempt
was at 18:31:57, connected at 18:31:58 and reached READY at 18:32:00.
The Friends screen appeared. Up to 16 established Discord HTTPS
sockets were observed on the preview interface. At 18:32:28 the
gateway closed and a CDN fetch failed around trial teardown. Some
avatars were missing after teardown. The timing cannot establish
which images failed during routing. No in-trial sticker picker result.
Both normal trials restored the network baseline. No message was sent.

For the twelve public Cheerful Choco WebPs, the isolated Edge fixture
decoded 1/12 by default and 12/12 twice with HTTP/2 off. The stricter
`-DiscordThumbnails` comparison through the loopback test gateway saw
1/12 and 11/12 respectively, with one request still pending. Both failed.
On one HTTP/1.1 connection the fourth of seven small transfers timed out.
On separate connections all seven completed. Disabling HTTP/2 does not
guarantee delivery or fix a single large file. The Mac route lookup for
the CDN currently selects a tunnel interface, so the complete Mac file
is a size reference, not evidence for a direct Windows path.

## Windows Discord upstream reads, 2026-12-13

Used a temporary loopback harness in the bridged Windows 11 ARM64 VM
with the system gateway, original interface and Schannel. The only test
requests were for public stickers. No Wintun, Mac relay, Discord account,
Geph or changes to network settings. The instrumented relay recorded
read times and byte counts. Wire totals include TLS overhead.

* The first [Cheerful Choco animation](https://cdn.discordapp.com/stickers/781291131828699156.png)
  reached 471,047 bytes on the Mac. Windows fetched its first and last
  8,192 bytes independently with HTTP 206. Both matched the corresponding
  prefixes of the reference slice hashes. These requests were controls.
  Slipstream cannot issue HTTP ranges for the application's TLS stream.
* On Windows the relay delivered all 30,461 encrypted bytes it read in
  the baseline run. No further bytes arrived before the three-second
  read deadline. A 15-second deadline also expired, after 30,417 bytes.
  All five current CDN IPv4 addresses returned HTTP 200 on separate
  delayed requests. None completed. Three stalled within records and
  two reached the client's 23-second deadline at a record boundary.
* Tested socket receive buffers, per-socket MTU, preconnection delays
  and different first-flight sizes. None completed the animation.
  No timing, buffer, MTU or framing change shipped from these experiments.
  A separate HTTPS control using [port 8443](https://developers.cloudflare.com/fundamentals/reference/network-ports/)
  also stalled at 23,590 bytes. The preview still uses port 443.
* A fresh Edge process per host failed to render the complete animation
  on both `cdn.discordapp.com` and `media.discordapp.net`. The two
  downstream totals were 25,872 and 25,028 encrypted bytes. Neither
  identifies the cause of the upstream silence.
* In a separate Windows-only control, 29 independent requests for
  consecutive 16 KiB ranges (last one shorter) all returned HTTP 206
  and matching Content-Range. Together they yielded exactly 471,047
  bytes in 16.34 s, with the same SHA-256 as the full animation.
  The test client owned its requests. A transparent relay cannot split
  Discord's encrypted HTTP request like this.
* Exercised the revised relay with experimental overrides removed.
  The 6,114-byte WebP completed with zero TLS errors. The full PNG
  stopped at 23,623 bytes on an immediate connection and 24,631 after
  a 2.3-second client delay. Each reported one upstream record timeout
  and zero delivery errors. This still fails the desktop media goal.

Two independent feedback errors reproduced in tests. A blocked client
writer could demote a peer, and an upstream timeout in a partial record
after a client half-close could count as progress. The fixes and new
system counters distinguish these outcomes. They cannot restore missing
bytes on an established connection. Keep the existing desktop and
complete-animation checks as the acceptance criteria.

## Windows Discord media on delayed connections, 2026-12-13

Edge on Windows 11 ARM64 loaded public CDN assets through a disposable
loopback driver feeding the system gateway on the original uplink. It
held back the client for 2.3 seconds to model an idle preconnection.
This tests the TLS and relay paths without installing routes. It cannot
prove that Wintun or the signed-in desktop app delivered the bytes.

* With 0.1.5 all three delayed handshakes lost the host hint and the
  three images were still pending at the deadline. Immediate requests
  worked. Starting the parsing budget on the first byte kept the hint.
* Wave still failed twice in Edge with a recognized host. Restoring
  ordinary TCP buffering alone failed three times. Collecting just the
  first post-handshake burst succeeded four times in the same fixture.
  This is a timing comparison, not proof of where the remote close began.
* With both changes and the delay, three fresh profiles each decoded
  three 256×256 avatars. Three more each parsed the 173,015-byte Wave
  animation. Three further profiles completed **both** on the same page.
  The new Edge smoke check rejected missing media and passed the fixture.
* Schannel decoded both PNGs and compressed Wave. The identity request
  still failed with curl 56 at 24,362 bytes. Keep this failure visible
  even when the browser renders. A separate local stack test drains
  173,015 bytes and FIN after a stalled reader resumes.

## Windows desktop sticker picker, 2026-12-13

Ran the packaged 0.1.6 system candidate on Windows 11 ARM64 without Geph.
With Wintun active, `-Trial -DiscordEdge -DiscordMedia` passed STUN and
HTTPS. Edge decoded three avatars and parsed compressed Wave. Schannel
decoded two avatars and parsed the same animation, then failed the
identity request at 24,354 bytes (curl 56). The media check failed.

In the signed-in desktop client, the channel opened and some images
appeared. Two previews showed errors while routing was active. Opening
Discord earlier in another trial produced 31 distinct HTTPS source ports
on the preview interface. One server sticker appeared, but all 12 visible
Cheerful Choco tiles showed errors near teardown. Fetch errors started
before shutdown. The last group overlapped disconnection. Neither the
socket count nor those errors identify a specific sticker request. Cached
images are possible. No sticker was sent. All three trials restored the
original IPv4 routes, DNS, proxy settings and preview adapter count.

For an independent comparison, used the first 12 public sticker IDs in
that pack from the [public catalog](https://discord.com/api/v10/sticker-packs).
Each group used concurrent Schannel requests through the delayed loopback
gateway above, without Wintun or a Discord session. These are controlled
requests, not a reconstruction of the client's encrypted traffic.

| Response | Complete | Observation |
|---|---:|---|
| WebP at size 160 | 12/12 | 3,256–8,488 bytes, RIFF lengths matched |
| Original PNG | 0/12 | HTTP 200 then curl 56, 11 of 12 stopped between 23,251 and 24,959 bytes, one at 10,763 |

The [first animation](https://cdn.discordapp.com/stickers/781291131828699156.png)
arrived on the Mac at 471,047 bytes over HTTP/1.1. A direct Windows
control timed out before HTTP. This reproduces the failure outside
Discord and Wintun. It does not isolate the upstream cause.

Edge reported 320×320 and fired `load` for the first 23,623 bytes alone.
The updated smoke test checks length and PNG end marker before rendering
the same bytes. The Schannel test also pins the SHA-256 of all 25 frames.
Both offline controls accepted the complete animation and rejected the
prefix. Schannel also rejected an altered byte. The revised isolated
Edge run hit its 22-second deadline. The new check still needs a Wintun
run after the transfer issue is fixed. Next compare bytes and EOF timing
at the upstream socket and client writer using the public fixture. Do not
log payloads, private URLs or messages.

## Windows Discord images and voice setup, 2026-12-13

The user signed in to Discord Desktop with the Windows 11 ARM64 System
Preview 0.1.3 active. They reported missing images and no voice connection.
No messages, private file URLs, audio or login data were needed to test.

### Images

Three Schannel GETs to public fixtures failed before HTTP in 5.09–5.24 s
(curl exit 35). In a separate TLS-verified control with the same original
interface, compared each address with and without a 100 ms delay after
the first record header. Reversed the order for the second address of
each host. With no delay all four attempts timed out. With the delay
both CDN addresses returned the complete PNG in 284–313 ms. Both media
addresses returned 401 for the CDN avatar path. Response status proves
that TLS worked, not that a private attachment can be displayed.

On installed 0.1.4 the system relay delivered both 256×256 PNGs, then
lost the uncompressed [Wave sticker](https://docs.discord.com/developers/resources/sticker#example-sticker)
mid-record. Later requests hit the original first-byte timeout again.
An independent short-client control reproduced the handshake failure
on both addresses with the 16 and 64 byte fallback splits (4/4).
Separating the header restored TLS on all four. Keep that timing in
all three modes on the two image hosts. The original framing of other
origins and the eligibility of the public login check have not changed.

An uncompressed GET on each of five CDN addresses directly on the
original uplink received only 16,655–17,547 of 173,015 body bytes,
despite HTTP 200 on every connection. Thus address rotation alone
cannot guarantee large transfers. The proxy cannot negotiate HTTP
compression or continue an encrypted HTTP request for the client.

### Voice

At 15:46:48 local time the control connection reached READY and entered
RTC_CONNECTING. Discord logged sends at 0, 1 and 3 seconds, then a UDP
timeout at 6 seconds. A separate STUN transaction through the preview
succeeded. The 0.1.3 evidence cannot locate the missing UDP response.
There was no Discord-specific UDP accounting on that version.

The connected socket was reused across all retries. In a controlled
loopback test a silent first mapping now gets one replacement on a
delayed client retry. The tests cover early duplicates, a changed SSRC,
nonempty address data, a prior reply and failure to open a new socket.
The preview reports counts for discovery and queueing independently.
The test demonstrates recovery from one failure mode. It cannot confirm
that the same fault occurred on this network or that a call now works.

### Installed Windows 0.1.5

The local ARM64 test binaries passed 48 browser and 23 system tests.
With the explicit browser proxy, three new Edge profiles loaded three
public 256×256 avatars each. The two fallback runs start from simulated
transport failures and then perform real downloads. No Geph connection.

The installed system preview used two 90-second trials. In the first,
one Edge fixture rendered three avatars. Another fixture from a local
file was still waiting at the observation deadline. The first PowerShell
check incorrectly splatted a scalar curl argument. After correcting that
test, the second trial decoded both PNGs and parsed the compressed
animation. An independent check repeated that result. The uncompressed
animation still failed with curl exit 56. Both fresh Edge fixtures still
showed three pending images at their deadlines. The smoke test remains
red. Do not equate the browser proxy result with desktop coverage.

No live call or stream was exercised on 0.1.5. Both trials ended with
matching route, DNS, proxy and adapter baselines. Next, isolate the
system-only Edge stalls by correlating a disposable profile's request
timings with the transport it used. Check discovery counters on the
next real call. Do not infer the cause from a successful STUN reply.

## Windows Discord first load and desktop startup, 2026-12-13

### Browser Preview

In the Windows 11 ARM64 VM, the 0.1.2 baseline missed the login form
on both cold starts. Two alternative initial split sizes also missed
twice each. The baseline stopped inside a TLS record at 22,940 and
22,825 bytes. Changing only the address order allowed one fresh render.
Another attempt delivered over 6 MB across the profile without a form.
Neither a successful browser exit nor an aggregate byte count is a pass.

An independent HTTPS request for the public login page with the short
client write schedule returned HTTP 200 on all five current addresses.
Four stopped at 21,904 bytes during the measurement. One delivered the
entire 49,152-byte sample in 260 ms. That address also worked when tried
first in the browser. The sample identifies a difference in transfer
progress on this network. It does not identify who interrupted the
transfer or imply a particular IP will keep working.

0.1.3 uses a bounded public sample to order the first connections. A
regression test also reproduced a race where an early failure invalidated
a concurrent 256 KiB success on another address. Retain that observation
only across the immediately following same-mode address retry.

| Final relay test | First navigation | Login form | Geph connections |
| --- | --- | --- | --- |
| Fresh Edge profile and relay 1 | `/login` | Yes | 0 |
| Fresh Edge profile and relay 2 | `/app` | Yes | 0 |
| Fresh Edge profile and relay 3 | `/login` | Yes | 0 |

These headless checks require the form and password field in the DOM.
Separately, a visible Edge window with a new test profile and the same
relay showed the login form on its first navigation to `/login` without
refreshing. A previous visual run timed out before observation. The
visible fixture has no DOM dump. No account was used. These results
cover the browser relay only, without system routing.

### Discord Desktop

After the official reinstall, the 0.1.2 timed system trial launched the
installed client through its normal launcher. At 15:03:16 local time it
requested the manifest, received it four seconds later and downloaded
all six required modules by 15:03:27. The updater reported up to date and
the renderer logged `launching`. The splash still showed **Checking for
updates** and no login form appeared during the trial. The last updater
query opened and released the database successfully. The cause of the
subsequent stall remains unconfirmed.

The trial recorded up to six Discord TCP connections via Wintun, two UDP
STUN replies and HTTPS 200. It exited 0 with matching IPv4 route rows,
DNS servers and user proxy settings, and no remaining preview adapter.

With the adapter off, a separate 0.1.3 diagnostic launched the versioned
client with proxy settings scoped to that process. A helper connected to
the relay twice. The updater connected directly and its manifest requests
reset twice (Windows 10054). This test cannot establish desktop startup
with System Preview 0.1.3. Neither trial exercised calls or streaming.

### Installed Discord Desktop with System Preview 0.1.3

On Windows 11 ARM64, started the installed system binary (SHA-256 prefix
`c64fd9684a33`) for one 90-second trial with Geph off. After the preview
routes appeared, launched the signed Discord client once from its normal
Start menu shortcut. The updater requested its manifest at 15:31:46.522
local time and reported up to date at 15:31:47.495. Required modules were
already installed. The updater window was gone by the 16-second sample.

The client also opened Edge for browser handoff. That tab appeared blank
when observed. Brought the desktop window forward and verified the login
fields, button and QR code there. The form remained after closing the
handoff tab. No refresh, restart, sign-in or handoff completion. This
confirms one successful desktop launch. It does not isolate the effect of
address selection from the earlier module installation.

Observed up to six simultaneous Discord TCP connections via Wintun.
HTTPS returned 200 and two STUN transactions succeeded through the
adapter. Exit code 0, no adapter left, matching IPv4 route rows, IPv4 DNS
servers and user proxy settings. Quit Discord via its tray menu and
verified no Discord or preview processes before pausing the VM. For the
next test, check actual message delivery, two-way voice and stream
playback separately. STUN alone does not establish any of these.

## Windows 11 System Preview and Discord, 2026-12-13

The ARM64 guest ran two separate 90-second Wintun trials. Each had
an HTTPS 200 on the temporary IPv4 address, two matched STUN responses
from `stun.cloudflare.com:3478` and an established TCP socket owned by
Discord on that address. Both runs exited 0 with no Slipstream adapter
left and identical IPv4 route rows, IPv4 DNS server lists and user proxy
settings before and after. Neither run tested actual audio or video.

The desktop updater initially saw repeated TLS EOFs. A standalone client
with certificate verification stalled on all five returned IPv4 peers.
On the same peer, sending the first record header separately produced
an HTTP response in 268 and 294 ms in two comparisons. Writing all three
records together stalled for seven seconds each time. With the new write
all five peers returned the expected 404 for the bare updater origin.
This only established TLS and HTTP reachability. The stock client also
received a manifest outside the tunnel between trials, so the change
alone does not explain every recovery.

During the second trial the installed client requested its manifest at
14:52:20 and processed it at 14:52:24 local time. It then reported
`InconsistentInstallerState` (current host also selected for install).
That error occurred both from launching the versioned binary and via
the normal launcher. Keep it separate from a connection failure.
Reinstalling with the signed ARM64 installer in ordinary interactive mode
reinitialized the installer database. Without the adapter, the client
again stalled fetching the manifest (Windows connection reset 10054).
The follow-up trial after reinstall is recorded above.

In Edge, applying the updater delay across Discord failed all three fresh
renders. Restricted it to the updater. On the final 0.1.2 relay test the
first Edge process exited successfully but had no form. One TLS record
stalled after 21,257 bytes and another connection closed after 4,065.
The relay received 402,795 bytes overall. A new Edge profile with the
same in-memory learning rendered the login form on attempt two
(8,427,065 bytes, zero Geph tunnels). A load after learning does not
establish reliable cold starts. See the earlier three-attempt case below.

## Windows 11 browser preview, 2026-12-13

The original preview rejected the protected service groups before lookup.
After admission changed, the system resolver in the ARM64 Parallels guest
returned a name error for `www.youtube.com.`. The configured resolver
answered the same A question over TCP. A single fallback query via Windows
DNS Client recovered the address. It uses the original six-second budget
and does not replace a private or mixed answer.

Windows curl through the relay received no bytes before the handshake
deadline for both media pages (exit 35). Host curl reached the markers on
both pages, but the Mac has its own routing. In a new Edge profile with the
installed ARM64 preview the short YouTube video played through to the end.
Discord returned the page title and icon but no login form, even after a
reload. A separate fresh-profile browser test saw a 12-second wait for
the first byte followed by another connection that stalled inside a TLS
record after 22,333 bytes. Neither a CONNECT nor a matching HTML title
proves that the browser received the scripts needed to render the page.
The transport cannot identify which encrypted resource stalled.

Across three diagnostic attempts, 17 connections reused one address
despite several addresses in DNS. Changing the split alone did not
reliably help. The preview now moves failed addresses behind fresh
alternatives and remembers a peer that carried at least 256 KiB. It
only ranks addresses present in a newly validated answer for this host.

The Windows `public_discord_recovery` test reused the relay but launched
Edge with a fresh temporary profile each time. Counts include background
traffic. The form check looks for a form and a password input in the
rendered DOM. The test discards the DOM without entering any credentials.

| Attempt | Bytes received by relay | Login form | Switches | Geph tunnels |
|---|---:|---|---:|---:|
| 1 | 401,335 | No | 1 | 0 |
| 2 | 6,164,774 | No | 1 | 0 |
| 3 | 8,375,109 | Yes | 0 | 0 |

This sequence took 56 seconds. It shows recovery in one run, with no
guarantee of a cold load. The final installed `--media` session opened
both tabs and showed zero Geph tunnels on the dashboard. Parallels did
not pass through tab switching during that check, so the interactive
Discord form and playback on this final binary remain unconfirmed.
The earlier playback observation preceded peer ranking.

## Chromium runtime review 2026-12-03

The official Chrome for Testing Stable and version catalogs selected
`158.0.8127.107`, revision `1727472`. Both catalogs and the Google Storage
object metadata matched the independent snapshots. The mac-arm64 archive is
105,065,585 bytes, generation `1796089578532280`, SHA-256
`9ab7c86e4bee7ad5d0d6ae4eb7f23ebf82392cb404ed1e92664095bd152265e7`.
The extracted executable has SHA-256
`6eb299c93fa56dadeb201176422b8acd3c48e26e68a42e123cec2ba8bf320285`.
[Official version catalog](https://googlechromelabs.github.io/chrome-for-testing/158.0.8127.107.json)

The disposable macOS runner tested merge `bbe7cc2ca34aee9d1c057332558a691faed215fe`,
whose tree matched PR #507 head `79ba126f7ea9c29fb72393af14d1d816bfa938f1`.
The binary reported the expected version and rendered the scripted local DOM
with its sandbox enabled. The runner verified the license and ABOUT files,
owned process exit and removal of the temporary profile, runtime and archive.
The DOM command emitted three CVDisplayLink warnings and exited successfully.
Artifact `15760695812` contains 11 JSON reports in a 9,165-byte ZIP with
SHA-256 `d1b6f43b43cc837a2c8f44bc4f4f40b2e3a48b17252bba0810e6278f69493825`.
[Hosted review and artifact](https://github.com/aiwaki/slipstream/actions/runs/47174786518/attempts/1)

OSV Scanner 2.3.8 retained the exact generic package with an empty ecosystem
and reported no findings. Vulnerability coverage remains unavailable for that
mapping. The integrity-only entry binds this archive through 2026-12-17.
An identity mismatch, expired review or scanner finding blocks admission.

## 2026-12-03 — Chromium startup shortened the pending-document observation

The [packaged browser fixture](https://github.com/aiwaki/slipstream/actions/runs/47093895920/job/144219075430)
recorded three HTTPS requests. The original browser requested the page at
17.561 s, the probe at 29.421 s and the original browser again at 36.770 s.
The 7.349 s between the last two requests missed the fixture's 7.5 s lower
bound. The same source tree had passed in PR #501 with a 9.186 s interval.

The worker set a deadline on entry and spent some of that time verifying
and starting Chromium and opening DevTools. A pending result requires eight
seconds with an outstanding main-document request. Measure those seconds from
the first matching DevTools `Network.requestWillBeSent` event. If the
capability expires too early, discard the inconclusive observation. A matching
`Network.loadingFinished` ends the outstanding document request even when
a subresource delays the frame. Wait for the completed frame to classify the
page or discard the inconclusive result at the deadline. Route preflight has a separate eight-second end-to-end deadline from worker entry.

## 2026-12-03 — a blocked Geph preference read stalled unrelated Safari resources

The relay used to read the current console user's Geph preference synchronously
before admitting each reviewed connection. A slow read or a wait for the
monitor's preference lock stopped the asyncio loop that forwards bytes for
other connections.

A loopback page in Safari 27.0 loaded a script through an established relay.
The script supplied the main text. The page reported success only after the
text appeared and its style matched. A concurrent reviewed connection started
a preference read held until the browser reported success, with a 2.5 s
safety timeout. On the old source, the timeout fired first. With the preference
read on its own worker, Safari reported both the text and style before that
read returned. Each arriving connection gets a fresh read of its console
user's choice. The handler samples live ownership after the await.

A second loopback peer paused in the middle of its SOCKS CONNECT reply.
An exact-host request was still occupying a Geph session after 14.2 s on the
old source. With the fix, the request released the session after 8.0 s and a
restart could acquire the drain. The blocking probe and the async client
also consume fragmented address and port fields fully before sending any
application bytes.

The protected Safari run on December 3 recorded a complete HTML response but
no usable main content by its deadline. Its per-flow observer was unavailable.
These local experiments establish defects in the relay and setup paths. The
request responsible for that particular navigation remains unidentified.

## 2026-12-03 — Safari received the page and stalled during rendering

In [readiness 47070510201/1](https://github.com/aiwaki/slipstream/actions/runs/47070510201)
Safari received the full main response for `xpersonatoy.com` over HTTP/2
(978,933 decoded bytes, response end 2.052 s). At 19.737 s the document was
still loading. The body had 45 characters of text and main had zero.
All 23 observed stylesheets were attached. Two of 31 external scripts had
no resource timing entry. Both were asynchronous. Several scripts and a
stylesheet finished at 19.073 s. These observations identify the stage of the
delay but cannot identify its cause. The preceding system-only Safari control
had visible content at 6.604 s. Chrome with Slipstream reached it at 10.698 s.
The earlier TLS error pages are a separate observation.

The passive observer reported `not_ready_at_navigation` with no flows. This
result covered worker exit, late readiness and control failure. It provides no
evidence about the route of the affected requests. Geph was up when sampled
after Safari with a zero recovery count. A subsequent recovery recommendation
in the control phase cannot establish a restart during the Safari navigation.

A local TLS 1.3/h2 experiment at the same source compared four direct
connections with four through the production handler and relay. Six concurrent
resources followed the HTML on each connection. All seven response bodies
matched in each pair (232,372 bytes per connection). After an intentional
17-second pause, the last response arrived at 17.105 s through the relay and
17.154 s directly. This checks concurrent forwarding on loopback. The
experiment used a controlled upstream and did not exercise Safari or a Geph
exit.

The follow-up opens the observer after the direct Safari control and verifies
a bounded startup handshake before installing the app. A timestamp before the
first selected navigation arms the capture; pre-navigation packets are
discarded. Import failure, BPF setup failure and failure of the control pipe
get separate diagnostic codes. The capture ends before Chrome and the control
downloads. This change concerns the measurement. The user's browsing traffic
and the browser's content deadline follow the existing path.

## 2026-12-03 — Safari TLS error during the first navigation after install

In both .37 runs Safari opened `https://xpersonatoy.com/` before installation.
With Slipstream running, the same browser reached its internal TLS error page.
Chrome opened the site later in each run. Geph finished restarting within each
Safari navigation, roughly 11 seconds after it began. The first run used the
same proxy logic as public .36, which had passed this check in 8.857 seconds.
The second included the ClientHello fix below. The saved observations cannot
identify which socket triggered the restart or whether the site sent a TLS alert.
[First run](https://github.com/aiwaki/slipstream/actions/runs/47007043970) ·
[Second run](https://github.com/aiwaki/slipstream/actions/runs/47018651720)

The diagnostic for this navigation reads the requested page host and the server
host named on Safari’s own TLS error page. Each value is classified as apex,
`www`, other or unknown. A passive observer on the disposable runner also
records the result of a SOCKS CONNECT to this exact site and the first visible
TLS record type in each direction. It starts alongside Safari setup, takes a
time boundary at navigation and closes before Chrome and the control downloads.
An incomplete capture or an unseen CONNECT leaves the route unresolved. A
matching CONNECT during the window does not identify the originating process.

## 2026-12-03 — a fragmented TLS handshake stalled before ServerHello

On `42dec562`, a loopback TLS 1.3 client reached ServerHello when its
ClientHello occupied one record. When the same handshake spanned two records,
the proxy could select a route using a partial server name. If the first
record contained the full name, the owned tunnel received only that record
and waited for the server to respond. The server needed the rest of the
handshake. Replaying the same prefix also timed out.

TLS permits handshake messages to span records ([RFC 8446 §5.1](https://www.rfc-editor.org/rfc/rfc8446#section-5.1)).
The input reader now assembles the handshake for name lookup and forwards
the original TLS records. The same 15-second deadline covers the TLS read,
and a fragmented first flight can retain up to 256 KiB of wire data. A
subsequent application-data record stays in the client stream for normal
relay. Local strategies can still reframe the first record and preserve the
following records.

[Readiness run 47007043970](https://github.com/aiwaki/slipstream/actions/runs/47007043970)
captured a Safari TLS error, but its report has no ClientHello record lengths
or connection-specific route decision. Geph restarted during the navigation.
The loopback reproduction establishes an independent transport defect. The
release still needs a successful native browser run on the corrected build.

## 2026-11-10: disposable Chromium startup sampled before final identity

PR476 head0b13edf passed all product checks and its authenticated dependency
audit. Chromium contract job129983590163 in run42860064822 failed before page
observation: its first LaunchAgent process sample reported UID0, expected501.
The workflow, launcher and Chrome151.0.7922.77 were unchanged from the preceding
green job129960015497 on the same macOS runner image. This failed sample lacks
command/state evidence, so it cannot prove a transient rather than persistent
wrong-UID execution. No retry or successful content observation is claimed.

The disposable launcher previously treated the first PID as a final process.
The production worker already handles a documented xpcproxy/root-to-console
transition. The harness now waits only for the exact target's recognized
pre-exec or exact open-command root phase within its original10s admission
deadline. Acceptance requires the expected non-root UID, exact command and
unchanged job PID, before that deadline; foreign UID/command, PID replacement
and persistent startup failure retain exact cleanup and fail qualification.
Diagnostics expose bounded state/PID/UID/command-match, not full argv. This
changes no routing, production launcher or browser readiness/memory budgets.

Evidence is retained in
output/continuation-20261110/source-review-refresh/pr476-schema2/chromium-failure.
Startup and late-observation RED cases preceded the fixes.83 affected Chromium
tests passed, then11 bootstrap cases passed after the deadline correction.
The first job state/PID fields remain authoritative over nested coalition fields;
a two-case synthetic parser regression failed before this fix and passed after.
The next actual job130002668089 exposed state=xpcproxy with the correct UID501
but a command outside our assumed trampoline argv. The actual argv was not
retained. Requiring a fabricated xpcproxy argv shape caused another early refusal.
The final correction follows the existing production phase contract: exact job/
PID in xpcproxy with root/expected UID only waits; it cannot be admitted even if
its command already looks final. After the phase, exact final command/UID and
unchanged PID/deadline remain mandatory.11 focused tests passed after recorded
RED, including persistent pre-exec, foreign UID and PID replacement.
The next actual job130011813167 on head df64b6e observed running/PID1512/UID501
but command-match=false and failed before page observation. No raw command was
retained, so its cause is still unproven. The preceding green baseline did not
have the new full command-equality guard. Do not infer a product browser defect
or relax the guard from this boolean alone. Bounded mismatch evidence is needed
before another behavioral change. Diagnosis and actual job log are retained in
output/continuation-20261110/source-review-refresh/pr476-preexec/chromium-failure.
The diagnostic job130018746723 then established same running PID1607/UID501,
fullopen argv0, expected893 versus observed571 characters and first mismatch342.
The exact mechanism is still unknown. A native owned-child probe independently
confirmed that changing one argv character preserves the kernel executable path.
The new full rendered-argv equality is therefore not a reliable executable
identity predicate. Its replacement uses exact proc_pidpath output, with the
existing private plist, target/PID/UID, deadline and downstream Chrome/profile
checks retained. This API is already used in public_update_ax; SDK libproc.h
and [Apple XNU libproc](https://github.com/apple-oss-distributions/xnu/blob/main/libsyscall/wrappers/libproc/libproc.c)
define the call. [The kernel implementation](https://github.com/apple-oss-distributions/xnu/blob/main/bsd/kern/proc_info.c)
resolves the executable vnode rather than rendered argv. Evidence is under
output/continuation-20261110/source-review-refresh/pr476-command-diagnostic.
No workstation browser or launchd job was started for the native child probe.
The exact kernel-path correction passed21 focused cases after RED and all87
affected module tests. A direct read against only the owned synthetic child
validated the new strict FFI wrapper, followed by clean child exit. Independent
review found no blocker. Invalid/empty/truncated native responses, foreign
executable even with matching argv, and API failure remain closed.
A fresh actual Chromium contract run remains required; fixture results alone
do not qualify the browser. Its two exact harness/test files are included in the
PR-only repair map, while the Chromium job remains mandatory and main still
requires full packaging after the immutable Geph producer.

## 2026-11-10: bind ancestor OSV responses to source-owned review

PR476 review identified a validator gap: evidence hashes bound the raw OSV
responses and receipts, but admission consumed only the separately retained
ancestor projection. A deliberately inconsistent fixture passed the old checker
even after a raw advisory was added and all outer hashes were updated. The
current retained production responses are all empty and consistent; this finding
does not establish an ignored advisory in the present candidate.

Schema2 explicitly connects each derivative ancestor to its raw response and
receipt. The checker compares advisory IDs and aliases with the projection and
requires the ordinary finding dispositions. The only legacy schema1 acceptance
is the previously published r4 review with its unchanged expiry. Raw payloads
and source/lock bytes stay unchanged. Regression evidence is in
output/continuation-20261110/source-review-refresh/pr476-r5/osv-query-regression.

Two scanner comments on the retained WAL fixture subprocess calls were reviewed
as false positives: both use argv lists with shell disabled; the executable,
versions, flags and local paths are fixed. No external command input reaches
either call. This does not claim a sandbox against an actor already controlling
the local checkout/filesystem. The original evidence bytes remain unchanged.

## 2026-11-10: current dependency audit identified a separate SQLite defect

PR476's ordinary product CI42842890680 passed. Its authenticated dependency audit
42842890479 found libsqlite3-sys0.30.1 affected by CVE-2026-119375 (aliases
RUSTSEC-2026-0459 and GHSA-72w2-rjgg-q729). A crafted local database and sibling WAL
with different page sizes can leave uninitialized bytes in a returned cache page.
This was not a source-owned review failure or evidence that this defect caused the
reported browsing stalls. The advisory was updated on November9; prior green
reports remain historical evidence.

An ordinary SQLx update cannot currently select the fixed wrapper: published
SQLx0.8.6 requires0.30.1 and0.9.0 still excludes0.39. The selected repair preserves
all SQLx0.8.6 Rust source and patches only its manifest to official wrapper0.39.1,
which bundles SQLite3.54.1. The complete Geph lock changes exactly two records;
all488 others, including dependency edges, are unchanged. Both macOS metadata
graphs pass --locked with bundled SQLite and no SQLCipher. The larger native
SQLite implementation remains disabled.

An isolated one-job SQLx build passed three cache/WAL/reopen, transaction/metadata
and SQL-error recovery cases. A separate fixture compiled the complete unmodified
old/new SQLite amalgamations and exercised the real sqlite3WalReadFrame through a
synthetic VFS. Six cases per engine detected the vulnerable old tail and verified
zeroing in the fixed engine, with unchanged payload, bounds and I/O errors. This
is a positive-control engine-function test, not a full database exploit or an
installed-app result. The two direct OSV queries returned no findings; a fresh
full dependency audit is still required.

The source review retains exact archive/license/manifest/FFI/test evidence under
security/geph-source-owned-review/sqlite-20261110. Workstation paths in retained
reports are redacted with original and transformed hashes recorded. The existing
Geph producer adds three SQLite checks to its same sandboxed test build; their
fresh execution, immutable r5 publication and all app gates remain required.

## 2026-11-10: refresh the exact source-owned Geph review before publication

The review bound to the unchanged Geph 0.4.3-r4 source expired on November7.
Current-date publication admission correctly rejected it on November10; historical
artifact verification continued to work. The existing successful R42367078722/1
and G42367845720/1 remain evidence for source1edbe80c, not permission to publish
under an expired review. No P was dispatched for this superseded source.

Fresh official OSV queries for `mizaru2@0.2.21` and
`geph5-broker-protocol@0.4.3` returned HTTP200 with no listed findings. Dated raw
responses and query receipts are retained in
`security/geph-source-owned-review/osv/20261110/`. A bounded manual review and
independent review found no new confirmed defect in the same three embedded
packages and production auth/bandwidth composition. All69 retained payloads,
20 embedded files, five final production files and16 source-edit chains matched.
Historical fixture results remain historical; no native fixture was repeated.

The new report and evidence catalog bind a review window through December10,
a 30-day maximum for these unchanged adapters. Changes to SOURCE, lock,
descriptors or file bodies invalidate that binding; a relevant new advisory or
source finding requires immediate reassessment. Full application/Geph dependency
audits and current-date publication admission remain mandatory. No package
exception was renewed, and no SOURCE, lock, runtime, feature, or vendor revision
changed. Prior allocation, cancellation, cryptographic and native-runtime limits
are preserved in the report. This is not an all-dependencies security clearance.

The policy-only refresh takes normal product CI. The immutable Geph r4 artifact
can be verified under its recorded policy while fresh audits assess the updated
review. After merge the new app source still needs its exact candidate and
required R/G/P; no old passing result is relabelled as a new-source pass.

## 2026-11-07: distinguish packaged Chrome startup failures before navigation

Main CI42221917459/1 failed in packaged-browser-qualification, before navigation,
with `chrome_start_failed`. All other common jobs, including native Stop-Quit,
passed; the required lifecycle aggregate reflected the browser failure. The
budget-only PR474 did not change this runtime, fixture or CI workflow. Its
512-character failure output retained only the static category, so the run does
not establish a Chromium crash, runner issue or causal runtime defect.

The diagnostic patch retains the remaining startup budget after spawn, wait
elapsed time, poll count, observed/last owned-root and DevTools states. It also
samples the direct child's exit code, signal, running or unknown state after
cleanup's first successful process-group census and before TERM. Reaping before
that census could erase a zombie root needed to discover surviving children.
This child snapshot is later than the last startup poll; running does not prove
successful initialization. A failed census leaves it unknown.

The snapshot is created only on a disposable-CI startup deadline failure and
emitted after existing cleanup. The original failure and cleanup-error precedence
remain. Eight-second classification, capability admission, readiness, process
ownership and all signal/cleanup bounds are unchanged. The report contains only
fixed fields, enums, booleans and bounded integers. The fixture validates the
exact schema and retains its 512-character input bound; unstructured/extra output,
unknown fields, wrong types and invalid ranges remain redacted. No stderr text,
path, URL, hostname, PID or capability is copied into the report.

Local evidence: the Python retention regression failed before the patch; 144
fixture/build checks plus eight subtests and 31 browser-worker Rust tests pass.
Rust tests use a command-local empty Tauri resource/external-binary list because
the worktree has no installed Geph sidecar; these are unit tests, not packaging
proof. Independent review found no blocker. Real packaged CI and Safari/Geph
qualification remain required. Evidence is retained under
`output/continuation-20261107/browser-start-evidence`.

A consumer-only rerun of the failed main CI would make the latest CI attempt2
while its existing candidate manifest still declares attempt1. The readiness
consumer checks that exact match, so such a rerun alone cannot admit the package.
No old run was retried and no candidate/run identity check was relaxed.

## 2026-11-06: retain bounded causes for a later Safari failure

The disposable live-site observer now preserves three diagnostic sources without
changing its readiness classifier, 20-second criterion, routes or retry count:

| Source | Retained evidence | Limit |
|---|---|---|
| Safari non-web document | Fixed scheme, error-category hint and truncation flag | English phrase matching only; unknown, ambiguous and unavailable are explicit. A hint is not a native network error code. |
| Existing StatusV2 | Separate heartbeat and health ages, health timestamp, recovery action/time/count | These are post-operation snapshots, not request-time admission proof. |
| Existing daemon log | Exact-host connect/first-payload/remote-close markers and daemon-owned restart timestamps | Last 64 KiB of the current log and `.1`, at most 32 events; no raw lines or arbitrary fields. |

The log reader uses fixed gate hosts, opens only regular non-symlink files,
deduplicates the same inode across rotation and discards partial lines. Coverage
flags expose truncation, missing sources and cooperative deadline expiry. Reads
share the existing two-second observation budget; a blocking filesystem syscall
cannot be force-cancelled. Rotation is not atomic, markers may be rate limited,
and older events are not scoped to the failing request. Missing events cannot
prove that no dial occurred or distinguish every hold/drain/circuit denial.
No production daemon logging or public status schema changes are introduced.

Safari title/body text stays inside the expression; the output and Python
sanitizer allow only fixed enums and booleans. Normal HTTP(S) documents do not
read title/body for this optional hint. Getter exceptions return unavailable.
The report contains no copied text, URL, hostname, log line or exception string
from these new fields. Readiness and complete-content checks remain unchanged.

Combined local verification: 140 tests and 158 subtests passed, including 14
transport VM cases and 17 error-hint VM cases. Tests cover byte/event bounds,
rotation, missing or malformed data, symlinks/FIFO, expired observation budgets,
privacy boundaries and unchanged readiness decisions. Independent review found
no blocker. This is observer validation only, not a native Safari fix or release
qualification. Reuse main03760fe5c's green baseline; UTC Nov6's three account-backed
attempts are exhausted. Retained command, hashes and log:
`output/continuation-20261105/preview35-release/safari-parser-control/owned-probe-qualification/readiness-r/diagnostic-followup/combined-focused.json`.

## 2026-11-06: ownership fix passes CI but Safari failure remains

PR472/main03760fe5c passes all12 common CI consumers and4 audit jobs. Its single
new-source R42152828184/1 still fails7/8 at the live-site gate: system Safari is
usable8060ms, selected Safari reports readiness_context_invalid20140ms. The last
sample is a1205-byte other document with164 body characters, no expected host,
HTTPS or navigation timing. Chrome on the same host is usable4862ms. The earlier
ownership defect is fixed independently; this run does not establish its role in
the browser failure. The diagnostic ZIP13472952760 and its4 exact members are
bound to the run/job/upload window and archive digest in the private receipt.

The owned PID changes from8086 after Safari to9038 after the curl controls,
18.105s later. The first status says up; the later one says down despite curl's
bounded HTTP200 prefix. The controls perform no restart; the holding lifecycle
fixture's intentional kill occurs only after release, outside this interval.
These snapshots cannot distinguish product recovery from Geph exit/KeepAlive.
The existing status_age_ms is heartbeat freshness, not health freshness.

Independent source review rejects a speculative initial-probe ordering fix:
amain runs the initial probe before PF/active. Active intentionally covers local
routing, while cold-start/hold/drain/circuit may deny a new owned route. Existing
no-dial tests specify that behavior; no new causal RED was established. Existing
daemon stderr has bounded failure/restart markers, but this run did not retain
it, and neither that log nor public status fully separates all admission denials.
Next diagnostics should preserve only existing fixed marker enums and health
age, plus a bounded Safari error classification. Do not infer TLS success from
server-first bytes or complete HTTP content from curl's128KiB control prefix.


## 2026-11-06: a transient Geph probe bypasses ownership hysteresis

The real `probe_geph → reduce_geph_probe_state → handle` path independently
reproduces a request loss. After one negative control-RPC sample, the reducer
keeps `_geph_up=True` for the established port, as designed. But `probe_geph`
unconditionally cleared `_geph_owned`; the handler's separate ownership check
then rejected the request before dialing. The saved owner, PID and command still
matched. Tests of the reducer and ownership probe in isolation had missed this
composition error.

On unchanged c5af92365 the new effect-free regression failed with0 owned dials,
0 downstream bytes, strikes1 and hold0; its10 healthy/negative controls passed.
The corrected probe pins the owner PID before RPC and revalidates it afterward.
A missed liveness sample may retain that verified identity for the previously
selected port. The miss remains negative: cold-start and the three-miss threshold
still govern readiness. An owner change during RPC invalidates either result,
including a nominally successful RPC from a replaced process.

The focused result is63 passing cases:20 new cases covering the first two misses,
missing/foreign/replaced ownership, positive and negative RPCs, cold start, the
third miss and an explicit external-port control;43 existing admission/recovery
cases. Nine legacy probe/recovery cases also pass. There are no new waits, restarts,
route choices or network probes. Actual socket, subprocess, storage and executor
effects are forbidden in the new fixture; the real ownership matcher and request
handler run against deterministic inputs. The independent review found no blocker.
Evidence is retained under the paired comparison's `readiness-r/owned-probe-*`
files. This establishes a source defect, not its occurrence during R42144912276;
that run did not retain the request-time admission decision.

## 2026-11-06: paired Safari control succeeds before selected-route failure

R42144912276/1 at c5af92365 ran the guarded system comparison introduced in
PR471. Safari reached usable content in7851ms before Slipstream install, with
owned service/files/anchors absent, PF disabled and system proxies disabled
before and after. The selected-route navigation then failed at20104ms: its last
sample was a1205-byte `other` document,164 visible body characters, HTTPS and
expected-host flags false, and no navigation/resource timings. All47 samples
completed. This is a different symptom from the earlier partial expected-host
document; the private browser error text was not retained and cannot be inferred.
Chrome reached usable content in5315ms; the other six browser cases also passed.

The post-failure sample showed the same owned listener/launchd PID8981, daemon8421,
Geph up, recovery rearmed, no restart/conflict and zero active sessions. It does
not show the admission decision made when Safari connected. Both curl controls
again prove only bounded HTTP200 prefixes. A single ordered pair identifies a
mode/time dependency, not a causal routing defect: external network/origin
variation and DNS/CDN cache effects remain uncontrolled.

The report archive13470350432 has digest
18c34d61ba69f30e77c41196182e54ad50536eba88674219d11366519f18d640.
Source/job/upload windows and the four member hashes are independently bound by
`output/continuation-20261105/preview35-release/safari-parser-control/qualification/readiness-r/failed-run-verification.json`
(SHA2b20a2202cb03740962d3a6640ad80153c3ba2266eec5688e8cf49af6493e28e).
The hosted cleanup passed; no soak or success attestations ran. This is UTC Nov6
account-backed position2/3, not permission for an unchanged retry. Code graph
tools were unavailable, so the subsequent source review uses narrow direct reads.

## 2026-11-06: Safari parser delay and an unobserved resource tail

R42134381208/1 at b80d8aec5 passed seven of eight browser cases. Safari on
`xpersonatoy.com` remained `loading` without DOMContentLoaded at the 20-second
deadline; Chrome reached usable content in 5380ms. The last completed Safari
sample at 18876ms had HTTPS/h2, navigation responseEnd3785ms and839468 decoded
bytes, but a596672-byte serialized DOM. Navigation bytes and serialized DOM
are different quantities; this does not establish a truncated response.
All40 observed stylesheets were attached, but the observer inspected only
the first128 of167 stylesheet/script nodes. Its14 untimed scripts were async.
Neither those missing timings nor the unobserved tail establishes a fetch stall.
The same owned PID/listener remained present after failure, with fresh status
and no restart hint. The two curl controls proved only bounded HTTP200 prefixes.

The authenticated report, independent review and public-page inventory are in
`output/continuation-20261105/preview35-release/semantic-qualification/readiness-r/`.
`failed-run-verification.json` SHA
e3235267b616ae76f6fa28240ae1d2f8f4112cd52038a3ebddf12a85144cffc5 binds the failed
run/artifact. A separate public response had167 static nodes too, but its prefix
contained56 styles and30 external scripts, versus40 and46 in the runtime sample.
Dynamic insertion and different response bytes prevent transferring ordinals
between these documents. The analytics `document.write` reference merely replaces
that function within a callback; it is not evidence of the parser's blocker.

The observer now inspects at most256 prefix nodes plus the actual last8 nodes,
de-duplicated. It reports coverage and the tail, and prioritizes unresolved active
styles and untimed classic synchronous candidates over untimed async scripts.
Those are observations, never claims that a request is pending or successful.
Collection duration is measured inside the page, excluding WebDriver transport
and JSON serialization. No URLs, script text, new requests or timers are added.
The retained RED omitted a late stylesheet; the new bounded fixtures cover that
case, an overflowing async prefix, an unreadable tail and private-string removal.

The next discriminating control is one Safari navigation before installing the
owned daemon, using the same observer and20-second readiness criterion. It is
called `system_without_slipstream`, not a guarantee of an unproxied Internet.
Owned-job/install/anchor absence and unchanged PF state must be observed before
and after. Enabled or unreadable system HTTP/HTTPS/SOCKS/PAC/autodiscovery refuses
the control; its raw settings never enter the report. External VPNs/routes remain
unobserved. A failure in both modes proves that Slipstream is not necessary to
reproduce this symptom; a difference only identifies a mode/time dependency.
One navigation per mode cannot exclude an intermittent origin or network problem.

[Apple documents isolated Safari WebDriver sessions](https://developer.apple.com/documentation/safari-developer-tools/webdriver/),
which the existing session lifecycle recreates for each navigation. This does
not isolate DNS/CDN caches or remove the order effect of the earlier navigation.
The control is separate diagnostic evidence and cannot satisfy, relax or replace
any selected-route release result. No deadline, route policy or workstation
configuration changes are part of this investigation.

## 2026-11-06: payload-qualified recovery leaves new requests in cooldown

R42111013665/1 at874472c95 failed both xpersonatoy.com browser cases: Safari
reached an error-page context after20s, and Chrome returned ERR_CONNECTION_CLOSED
in515ms. The other6 browser cases passed. Both bounded controls returned usable
HTTP200 prefixes. Passive samples after each failure showed the same owned
PID7754 in launchd and the loopback listener, fresh daemon StatusV2, Geph up,
no conflict or restart recommendation, and zero active sessions. Thus an absent
listener is not an explanation for this run. Samples do not record the actual
admission decision and do not prove this run's cause. Authenticated reports are
in `output/continuation-20261105/preview35-release/readiness-runtime-r/`;
failed-run-verification.json SHA
5702e28867dc36479fd15c7e35b9647c62b709b3c9c9e6ea7d44275ca17dd6d5 binds them.
The long soak and success attestations did not run. This was the third protected
dispatch on UTC2026-11-05; do not repeat it or bypass the daily budget.

Source review and a deterministic request-level regression established a
separate concrete defect: execute_owned_geph_restart sets a30s backend hold;
_recover_owned_geph_for_replay_blocking then proves payload and the successor
PID but returns success without clearing that hold. The allowed first-flight
replay can succeed while the next request is refused. The retained RED uses the
real suspender, restart/successor/payload logic and request handler, with bounded
fake process/network effects: recovery=true, hold_until=130 at time100, no next
owned dial and no client bytes. It performs no real network or service operation.

The fix clears the original hold after that proof and before releasing the drain.
Existing background payload canaries likewise commit their successful proof.
Both pin a hold generation; canaries also pin ownership/PID across the batch.
A newer suspension, even with identical reason/deadline, invalidates the older
result. A short reentrant lock serializes suspension, expiry and hold commits;
no I/O or await runs under it. A delayed canary failure cannot request a restart
for a changed backend. The initial17 focused cases pass, including a real next
handler request, shutdown, ownership/PID drift and changes during gather.
These tests do not establish release readiness or installed-Mac behavior.
The follow-up review found that all four legacy semantic/preflight commits could
erase a newer hold with an older positive payload. No PID replacement is needed:
another active reviewed-geo stream can fail, suspend the backend and advance its
generation; a monitor control probe can then restore liveness on the same PID.
The old caller's identity checks still pass. Its later unbound clear erased the
new hold and persisted stale route authorization. The learning mutex does not
serialize that failure path; session/drain ownership only prevents a restart.

The deterministic RED at a8bae54b6 exercises the real semantic, incomplete,
stable and TLS-preflight paths plus a delayed preflight commit. All five stale
cases fail while four fresh-proof controls pass: generation1 becomes2 with
identical PID/reason/deadline, yet hold130 becomes0 and one route write occurs.
No network, system process or private storage operation is allowed. Evidence is
under `output/continuation-20261105/preview35-release/semantic-hold-generation/`.
Generation now travels with the positive result from before the probe/batch
through its commit, including recovered probes and all three preflight factories.
The hold guard and in-memory learning commit together; disk persistence is outside
the hold lock. Fresh proofs retain the existing behavior. This causal local
regression does not attribute the previous external-site failure to this race.

## 2026-11-06: Chrome connection close without a contemporaneous backend sample

R42095886020/1 at7a827fcbd passed Safari xpersonatoy.com in8036ms, but Chrome
returned ERR_CONNECTION_CLOSED in188ms. The other3 sites passed both browsers.
Direct curl received a usable HTTP200 prefix; the owned-Geph control returned
curl7/connect/status0. The coordinated Geph fixture passed before and after the
matrix, which does not prove listener availability at the failed navigation.
The authenticated failure archive and job binding are under
`output/continuation-20261105/preview35-release/readiness-native-r/`.

Source inspection found no direct user-Geph stop in daemon install/uninstall.
The held fixture has already crashed its tray. A separate conditional path does
exist: failed startup payload canaries can recommend a restart; the monitor can
perform it once active sessions drain. A new owned-route request then closes
without switching exit, as explicitly required by the October25 decision.
Neither that restart nor the reason for the missing control connection was
recorded in this run. Joining recovery or changing admission is not yet justified
as a causal fix for this failure.

The live-site sidecar now samples existing StatusV2 plus the owned LaunchAgent PID
and loopback listener after a browser failure, before browser cleanup, and after
the single owned control. It uses bounded file reads and a shared2s budget for
read-only launchctl/lsof calls. Status age and sample duration remain explicit;
the snapshot is not atomic and cannot prove what happened before sampling.
Only fixed classifications, booleans, timestamps and numbers leave the sampler;
no raw commands/output, account settings, keychain data or page content are added.
Missing/failed observations stay unknown; they cannot satisfy release acceptance.
There are no new network probes, navigation retries, readiness waits or routing
changes.106 focused tests passed, then9 focused followups passed, covering
pre-cleanup ordering in both browsers, absent versus unobservable listener,
successor PID mismatch, redaction, bounded reads and unchanged failure results.

## 2026-11-05: native authorization loses timeout and pre-cleanup evidence

Main CI42080793003/1 at adf6521c4 failed the Stop-Quit fixture during
`root_lock_failure`. Authenticated artifact13440838699 (ZIP SHA
5de4bbc10176dd80f56d513a4c450fe9272ce16c2ecb48c215d596559e71cc79)
records one confirmed AX submission followed by176 pending observations, then
`native authorization observation unavailable; stage=script code=None`.
The native Cancel case passed; cleanup reported no errors. This is a failed
release gate, not evidence that the application or new Safari observer caused it.

Two source defects are established independently. A private subprocess timeout
was reduced to the same generic exception as malformed or unavailable script
output. A deterministic execution through run/applescript/auth_action/authorize_until
reproduced the exact reported failure when the last read consumed the remaining
0.5s of the original90s budget. This demonstrates lost classification; the old
CI report cannot prove that its own terminal exception was that timeout. Also,
the failure snapshot ran after the enclosing contexts had released the installer
lock and deleted the temporary admin account. It described post-cleanup state.

The correction retains a private timeout type without arguments or output and
reports observer timeout versus exhausted authorization budget, elapsed/remaining
time and the previous state. The first snapshot now runs inside both fixture
contexts before cleanup and is not overwritten during unwind. The primary redacted
failure is retained separately from a later fixture-unwind error. Cleanup still
executes, and a cleanup exception remains the propagated Python exception; both
causes are preserved in the report. The temporary account's random password is
verified once against the local Directory Service node with dscl authonly before
any native UI action. Admin membership alone did not prove usable credentials.

The original90s deadline, one-submit rule, permitted AX retries and acceptance
predicates are unchanged. No confirmation replay, product routing change or native
harness execution on the workstation is introduced. A possible Cancel-window
turnover race and whether the native UI accepted the password remain unproven.
The existing lock-failure case's generic admin-error predicate also does not by
itself prove that root reached lock acquisition; this remains a coverage limit.

Focused50 tests passed, then8 focused followups passed after review added primary
failure preservation. Seven new regression cases cover private timeouts, original
deadlines, no action replay, snapshot ordering, cleanup, redaction and rejected
fixture credentials. Independent review found no new blocker. Native CI is still
required. Evidence and the deterministic reproducer are retained under
`output/continuation-20261105/preview35-release/main-observer-ci/auth-review/`;
`failed-ui-verification.json` binds the original failed artifact and job metadata.

## 2026-11-05: retain transport and parser-resource evidence in the same observation

The failed hosted Safari report cannot distinguish an incomplete document fetch
from a parser waiting on another resource. The observer now records navigation
encoded/decoded/transfer byte counts separately from DOM serialization, plus
bounded script/stylesheet timing and attachment evidence. It examines at most 128
nodes and 1024 Resource Timing entries, retains at most 16 missing-evidence rows
and the last examined node, and explicitly reports truncation. Node ordinals,
fixed enums, booleans and bounded numbers are retained; URLs, page text, CSS,
exception messages and URL-derived identifiers are not. An unavailable optional
API returns unknown without changing the independent readiness decision.

A second evidence loss was present in the Python recorder: a timeout or pending
request overwrote the final snapshot with unknown fields. The report now also
keeps the last completed observation with its original elapsed time, distinct
from the final timeout. It never presents older evidence as a fresh observation.
Routing, navigation count, polling deadline and usable-page criteria are unchanged.

Local Chromium loopback fixtures exercised normal loading, a deliberately held
stylesheet followed by release in the same navigation, and a short stylesheet
response with `net::ERR_CONTENT_LENGTH_MISMATCH`. While CSS was held, the browser
reported 240251 received HTML bytes but only 141 serialized DOM bytes, readyState
loading and no inline-script execution. Releasing that one CSS response completed
the same document. The short CSS response produced a browser network failure even
though a stylesheet object existed. This agrees with the limits of
[Resource Timing](https://www.w3.org/TR/resource-timing/#sec-resources-included)
and the [HTML parser](https://html.spec.whatwg.org/multipage/parsing.html#pending-parsing-blocking-script):
timing/attachment observations are evidence, not proof of a usable response.
They neither identify the earlier hosted fault nor qualify the new release.

Focused 105 Python tests and eight executed JavaScript VM cases passed, covering
unknown/zero/malformed values, exceptions, collection/output bounds, privacy,
unchanged classification and preservation across a later timeout. Review added
ordinal-bound and attached-partial-stylesheet cases; only those focused tests
were repeated. The three real Chromium paths used an isolated profile and a
loopback fixture; both owned processes exited. Two initial fixture waits required
the pending inline script to already exist in the DOM and timed out; the corrected
fixture observes the actual stylesheet boundary. All attempts are retained under
`output/playwright/transport-20261105/`; the source/result hashes are bound by
`output/continuation-20261105/preview35-release/safari-diagnosis/transport-diagnostics-verification.json`.

## 2026-11-05: bounded curl control reports its size cap as receive error 56

Readiness `42031470021/1` for source `82b3c2a77` stopped before the soak:
Safari `xpersonatoy.com` stayed loading with 15 visible text characters and no
DOMContentLoaded through its existing 20-second deadline. Chrome and the other
three sites passed. Both bounded curl controls reported HTTP 200 and exit 56;
the retained sidecar contains neither their byte counts nor raw stderr. That
evidence remains inconclusive; it cannot retrospectively establish the cause
of either control failure or of Safari's incomplete document.

One execution of the same bounded control command on the unchanged workstation
network reproduced a separate classification defect. System curl 8.7.1 over h2
returned HTTP 200, exactly 131072 response bytes and exit 56 with:

```text
curl: (56) Exceeded the maximum allowed file size (131072) with 131072 bytes
```

The observer had accepted exit 63 for its deliberate size cap, but treated every
56 as an unavailable route. The correction accepts 56 only when the entire local
diagnostic matches the configured cap, the returned prefix is exactly that size,
and the status marker is present. Ordinary resets/EOF, missing or mixed stderr,
short/oversized bodies and mismatched limits remain unavailable. Existing status,
denial and challenge classification still applies. A usable bounded control is
not a complete document or a usable browser; browser failure continues to block
the release. No routing, deadlines, retries or protected-run policy changes.

Three new tests reproduced three failing assertions before the correction;
99 focused live-site/readiness tests then passed, including nine rejection
fixtures. Offline replay of the actual captured body/status/stderr now yields
`size_limit` and usable control evidence. Private evidence is in
`output/continuation-20261105/preview35-release/safari-diagnosis/`, notably
`bounded-control-request/` and `control-fix-verification.json`. The old protected
report has not been rewritten or accepted, and no fresh protected run was started.

The same workstation obtained a full anonymous document and all 14 stylesheets
before its first inline body script; each stylesheet completed in under two
seconds. This is a different network/version observation, not a `.35` Safari
reproduction. `resource-structure.json` counts newline-normalized UTF-8: 837796
bytes; the saved response has 838295 decoded bytes including 499 CRLF pairs.
Neither number measures the failing CI response. Its early stylesheet/inline
script boundary is a hypothesis to inspect, not a routing diagnosis.

A private read-only Safari expression retains navigation byte counts and bounded
script/stylesheet timing and attachment state, without page text or URLs. Nine
offline fixtures and syntax checks passed. After the user unlocked the Mac and
authorized temporary JavaScript from Apple Events, one normal Safari27 navigation
completed on the restored `.31` and current network. It received838287 decoded
HTML bytes by2746ms, reached DOMContentLoaded at6179ms and load at12466ms.
At5.134s the DOM serialization was47662bytes while the navigation already reported
the full decoded body; at10.186s it was interactive with all38 observed stylesheet
objects attached. A screenshot at30s visibly confirms styled content and images.
This demonstrates why DOM size cannot substitute for network body size; it does
not establish the cause of the earlier `.35` failure on a different machine.

The test window was closed and the JavaScript permission restored to off, including
an independent read after reopening settings. Remote automation remained off.
The earlier WebDriver session and two AppleEvents setup attempts navigated zero
times; their reports remain separate. One setup read preceded the asynchronous
checkbox change, so its immediate restoration claim was invalidated and superseded
by the later confirmed off state. `safari-observation-summary.json` binds the final
report, expression and screenshot in the same private evidence directory. Missing
resource timing or a missing stylesheet object remains ambiguous, not proof of a
pending or failed request. The installed `.31`, external Geph and network were
not changed. The failed CI result remains failed; this was not release qualification.

## 2026-11-03: Safari visibility failure with insufficient document evidence

Readiness run `41624356058/1` for candidate `0b4cc942b` failed its live-site
guard before the soak. On `xpersonatoy.com`, Safari completed 62 observations
without an observation timeout, but remained unusable at 20.122 seconds.
The final observation was the expected HTTPS origin over h2, with a secure
context, `readyState=loading`, no DOMContentLoaded, and a nonvisible body.
Chrome reached usable content in 6.073 seconds; the other three fixed sites
passed in both browsers. Both control requests reported HTTP 200 followed by
curl receive error 56, so neither control established an available route.

This does not identify the cause. The existing `response_complete` field means
only `navigation.responseEnd > 0`: Resource Timing also records end timing for
[aborted fetches](https://www.w3.org/TR/resource-timing/#sec-resources-included).
The [HTML parser](https://html.spec.whatwg.org/multipage/parsing.html#parsing-main-incdata)
can also wait for a parser-blocking script or a stylesheet blocking that script.
Neither timing nor a loading document alone proves a truncated response, a
network-routing defect, or a page-script defect. The failing H and passing F
live-site harness/workflow sources were identical; that does not establish
identical network conditions or attribute the failure to their unrelated diff.

The report previously discarded document size, text lengths and visibility
signals already measured in the same browser observation. First/final snapshots
now retain those counts (nonnegative integers capped at 16 MiB) and visibility
booleans. Optional body presence, display-none, visibility-hidden, nonpositive
opacity and positive-rectangle flags distinguish absent, hidden and zero-size
bodies. Style/geometry flags are null when the body is absent; diagnostic read
failure produces unknown values, not a failed or successful readiness result.
Only fixed keys, booleans and bounded counts enter the report. HTML, text, URLs,
CSS values and exception messages are not retained by this addition.

`document_bytes` is UTF-8 serialized DOM size, not network transfer size;
text lengths are trimmed JavaScript string lengths, not byte counts. These
diagnostics cannot by themselves distinguish incomplete HTML from a blocked
parser. Routing, navigation count, polling schedule, deadlines, classification
and interactive settlement remain unchanged. The next admitted observation must
be interpreted alongside these limits, not treated as a reason to retry until
the site passes or to relax the release gate.

Scoped verification: 89 guarded Python tests passed without native/network
calls; eight offline JavaScript VM cases compared the original observation with
the extended one, including absent/hidden/zero-size bodies and a diagnostic
exception. The original evidence stayed identical. Private evidence is under
`output/continuation-20261101/preview34-release/safari-stall-evidence/`.
These fixtures do not qualify browser rendering or prove the live stall fixed.

## 2026-11-01: successor observation failure retained the restart drain

After the recovery-lifetime repair, a separate guarded test reproduced a drain
leak in `execute_owned_geph_restart`. The real execute → successor polling →
listener → `_run` chain received a synthetic `OSError(EMFILE)` from `subprocess.run`
on the successor `lsof`, after one successful kickstart. The exception escaped
the manual cleanup branches: the drain stayed reserved and a fresh session was
refused. The replay caller had not entered its payload-cleanup `finally`, which
starts only after execute returns `restarted`.

The repair puts all work after a successful drain reservation under one
owner-only `finally`. It removes the seven manual releases rather than adding
another potentially overlapping release. Only the final normal `restarted`
return transfers ownership to payload qualification; exceptions and unsuccessful
returns release it. Existing command handling, ownership checks, statuses and
exception propagation remain intact. The injected unmanaged mode leaves an
existing reservation untouched.

The original RED, candidate patch and guarded checks are retained privately in
`output/continuation-20261101/geph-recovery-lifetime/drain-followup/`. No actual
descriptor exhaustion, subprocess, service or network operation is needed to
reproduce this cleanup defect. This evidence does not attribute a historical
reconnect to resource exhaustion or qualify an installed app.

## 2026-11-01: cancelled callers broke shared owned-Geph recovery

Review after the public .32 → .33 update qualification found a separate runtime
defect in `_coalesced_owned_geph_recovery_for_replay` at main `b7587b51d`.
Three event-controlled tests reproduce it without sockets, native service
operations or account access:

| Schedule | Old result | Required result |
|---|---|---|
| First caller cancelled while the blocking worker runs | Worker returns true but nobody publishes it; a follower times out. | The follower receives the completed worker result. |
| Follower cancelled while other callers wait | Its unshielded wrapper cancels the shared future; other callers receive cancellation. | Only the departing caller is cancelled. |
| Follower reaches its own deadline | Its timeout cancels the shared future and other callers. | Only that caller times out; the others retain their own deadlines. |

The repair publishes the executor's actual job under the existing lock. Each
caller wraps and shields it separately. Worker completion owns the result even
when no caller remains; wrapper callbacks observe abandoned exceptions. The
existing bounded executor is reused, with the first caller's context preserved.
Queue time now counts toward every caller's existing wait budget, including the
first caller. A timeout cannot remove queued work or authorize a duplicate job.
This does not add a new executor, change route policy or cancel blocking effects.

Private before/after source snapshots, guarded logs and review are retained in
`output/continuation-20261101/geph-recovery-lifetime/`. The identical three causal
assertions fail before the fix and pass afterwards. These tests exercise the
production coalescer with a controlled worker, not an installed Geph restart.
They do not identify the cause of a historical reconnect, prove continuous media
delivery or cover every exceptional drain-cleanup path.

## 2026-11-01: incomplete DNS responses and semantic client cancellation

The remaining PR376 checks were reconciled against merged main `3c18627f8`.
Two source areas had reproducible defects independent of live sites or accounts:

| Boundary | Reproduced failure | Scoped repair |
|---|---|---|
| DoH HTTP body | The standard library's sized read returned a valid DNS prefix even though nine declared body bytes never arrived. | Reject a nonzero remaining Content-Length before accepting DNS records. |
| DNS message | A TC-marked reply containing an A record was accepted. | Reject the truncation flag before answer parsing. |
| Accepted semantic IPC client | Cancellation before the write stage skipped writer cleanup; encoding failure did likewise, and waiting for close had no deadline. | Cover the whole handler with cleanup and retain the existing two-second budget for closing. |

The DNS tests use actual `http.client.HTTPResponse` framing over BytesIO. The
two causal cases fail on the old source and pass with the repair; all18 focused
cases cover complete length/chunked/EOF framing, malformed chunking, size limits,
provider fallback and positive/negative caches. TLS verification and existing
cache bounds/TTLs remain unchanged. The existing HTTP response stub now exposes
its completed length; it does not stand in for the new framing regressions.

Semantic IPC uses the same guarded fixtures before and after: five failures and
eight passing controls become thirteen passes. Header/body/dispatch/drain
cancellation, exact normal/error responses, encoding failure and bounded close
are covered. Dispatch is simulated in memory; these tests neither create a real
Unix listener nor prove revocation of a thread effect after cancellation.

Both patches were independently reviewed before applying. Their source/test
hashes and before/after evidence are retained privately under
`output/continuation-20261101/remaining-pr376/recovery/{dns-next,semantic-next}/`.
The source fixes do not identify a historical reconnect or qualify an installed
app. They complete these two validated input/cleanup findings without importing
unproved gzip, critical-object or redirect behavior from the old branch.

## 2026-11-01: lazy worker start/close and terminal updater checks

A deterministic fake-thread schedule exposed two lazy-worker races: closing
between thread publication and start raised join-before-start, and stopping
between the fast stop check and lock admission still allowed thread creation.
The same fixtures change from two failures and six passing controls to eight
passes; no real thread, browser or network is used. The repair rechecks stop and
starts the published thread under the lifecycle lock. The existing stop check inside the worker prevents a late browser launch;
these cases do not establish a leaked browser or explain a past reconnect.

PR447's first hosted Rust run failed the rollback identity mutation assertion at
updater_transaction.rs:3804. The log discarded the Result and does not establish
which early-return branch or lock owner was involved. The public completion
check deliberately returns false while its nonblocking transaction lock is busy,
before reading the changed executable. Parallel fork retention of an open file
description is an already documented fixture concern in daemon_update tests.

Terminal mutation fixtures therefore keep one owned lock while exercising the
unchanged validation body. A separate public-path control retains a cloned file
description, checks exact deferral for both healthy and changed executables,
then explicitly releases it and checks completion or the identity error. Explicit
unlock belongs only to test cleanup. Production lock inheritance, nonblocking
admission, ACK requirements, receipt validation and executable hashing stay intact.
This makes the two contracts independently testable without treating a delayed
validation as acceptance or retrying until a failure disappears. Hosted native
results are recorded in the current checkpoint; no local native run was made.

## 2026-11-01: cancellation and late outcomes in shared recovery work

PR376 reconciliation against merged main `dcbc56f40` found two independently
reproduced defects beyond the already repaired idle TTL and no-dial accounting.
The evidence is local, deterministic and in memory; it does not identify the
cause of any particular historical Reconnecting report.

| Boundary | Reproduced old behavior | Required ownership |
|---|---|---|
| Shared DoH/app-owned DNS lookup | Cancelling a follower cancels the shared future; cancelling the first caller can raise `UnboundLocalError` in cleanup and discard still-running work. | Resolver completion owns the inflight entry; individual callers await through a cancellation shield. |
| Route circuit probe | A cancelled admitted HalfOpen probe retains its slot until the five-minute idle expiry. | The admitting task must release its unfinished permit without reporting a transport failure. |
| Route circuit result | A slow Closed attempt can complete a different task's newer HalfOpen probe, either clearing it or reopening the circuit. | A result consumes its own attempt token once, and only in its original registry generation. |

The DNS repair keeps the blocking resolvers, cache TTLs, route eligibility and
system-DNS path unchanged. It preserves `None` versus `[]`, retains one executor
job while any caller leaves, and consumes an abandoned worker exception. The
repository regression originally had six failures and two passing error-path
controls on the old functions; all twelve final focused cases pass with the
repair. Source-function hashes and guarded receipts are in private
`output/continuation-20261101/remaining-pr376/recovery/`.

The three route-circuit failures use the actual runtime wrappers and registry;
no socket, real shutdown or live backend is exercised. The explicit production
cancel caller observed in this review is daemon shutdown; ordinary browser tab
closure has not been established as that trigger. Separately, late results from
concurrent admitted attempts need no shutdown to cross the old key-only boundary.
Private causal evidence is in `remaining-pr376/permits/` under the same root.

Independent review caught a candidate-only replay regression before publication:
a successful second Geph attempt was treated as a duplicate result of its failed
first attempt. Two recovered requests then accumulated enough Closed failures to
suppress a third request. The same guarded full-handler fixture fails on that
candidate and passes after replay receives a separate generation-bound Closed
observation. All three clients receive the complete fixture payload. General
duplicate completion remains rejected, and late replay success cannot alter a
newer Open/HalfOpen/Closed generation. This is not a defect attributed to main.

The browser-probe server had the same missing lifetime boundary at a different
layer: listener close returned while an accepted client's delayed `to_thread`
work could still submit a result. Cancellation during frame reading also skipped
writer cleanup. Two in-memory old-code cases fail, while the before-close control
passes. The candidate scopes authority to one listener generation and drains
admitted callbacks asynchronously; a timeout fails closed and retains the handle
for retry. It does not revoke the shared runtime used by a later listener or
remove a socket with a different inode. Evidence is in `remaining-pr376/browser/`.
These are IPC lifetime checks, not a physical browser navigation qualification.

The retained gzip/critical-object diff expands existing identity-only or JS-only
contracts and is not admitted merely because it exists in an older branch.
Established-stream recovery, sustained media and physical sleep/network changes
remain distinct qualification gaps, not conclusions from these fixtures.

## 2026-11-01: Telegram transport update and candidate reconciliation

The shipped source base was tg-ws-proxy 1.8.1. Retained PR386 contained a 1.11.2
candidate alongside unrelated changes; only its Telegram sources, tests and
source inventory are carried forward. The official archive for commit
`307a384ab7f522e34bb1a045884d0bd90f40bee5` matches SHA-256
`db9048b56faaf64f43f1a4f4833e45ad4ba8a7b1ee27c8ed5f7f4467db7326d1`;
all 15 original modules and LICENSE match the retained inventory. Local patches
are recorded in `vendor/tg-ws-proxy/LOCAL_CHANGES.md`, not represented as pristine
upstream files. The [1.11.3 release notes](https://github.com/Flowseal/tg-ws-proxy/releases/tag/v1.11.3)
recommend 1.11.2 because of TLS compatibility failures. A comparison with
unreleased `1636903c8fd4c2b58db5c6f81736fec5489cdec8` does not qualify that snapshot.

The old review's missing CF refill applies to the candidate, not shipped 1.8.1.
Scheduling refill on a miss restores cold-start, failed-warmup and redirected-DC
recovery while preserving single-flight admission and owned cleanup. A separate
completed-connector/cancel interleaving exposes an unclaimed socket in 1.8.1;
the candidate's retained cleanup closes it. These fixtures establish lifecycle
defects, not the cause of historical reconnects. Explicit CF workers default to
an empty list in the embedded launcher.

The quick-ACK concern was not substantiated. The WebSocket path preserves native
framing and ACK bytes. The new HTTP adapter is a different transport:
[TDLib's HTTP transport](https://github.com/tdlib/td/blob/master/td/mtproto/HttpTransport.h#L30-L32)
declares quick ACK unsupported. Without endpoint-specific evidence, interpreting
an arbitrary negative four-byte HTTP body as a native ACK would be speculative.
The candidate's error classification is therefore retained. Fourteen guarded
characterization cases passed; they do not qualify live Telegram or cryptography.

The daemon's Telegram startup catches import failures and keeps the main daemon
running, so a healthy generic lifecycle status cannot prove the frozen Telegram
closure. The existing offline transport self-test now requires the vendor H2
modules and HTTPX dependency imports, constructs an H2 frame and client, and
closes them without a request. Missing modules or initialization failure fail the
self-test. Its existing JSON contract and QUIC matrix are preserved. Pull-request
packaging invokes that same CLI in the built daemon after resource verification;
no second app verifier or privileged transport qualification is introduced.

Private source verification, old/new pool evidence and protocol characterization
are retained under `output/continuation-20261101/telegram-recovery/`. Actual frozen
execution and exact-head CI remain separate gates. No workstation
service, browser, live target endpoint or account was exercised in this review.

## 2026-11-01: unavailable Geph recorded failures without a dial

After the shared cooldown repair, a separate `handle` branch still called circuit
admission and recorded failure when initial readiness was false or a drain
refused a session reservation. No backend helper had run. Two such outcomes could
open the service group's circuit; after its one-second interval, another no-dial
request could consume the half-open permit and reopen it. The monitor's healthy
probe reducer does not reset that circuit, so a newly ready backend could still
reject the next request to this group.

The fix removes the entire no-attempt branch, including admission. Removing only
the failure record would leave an acquired half-open permit without an outcome.
Normal attempts and actual failure handling remain unchanged. This is a bounded
route-scoped recovery delay, distinct from the previously repaired 30-second
shared hold. It is not evidence for the cause of historical reconnect incidents.

Two guarded in-memory tests use the actual handler and registry. Both fail on
base `cbc3502e` and pass with the branch removed: repeated unreadiness preserves
an empty registry, and drain preserves an expired Open entry including its idle
activity and permit. After the real healthy-probe reducer, the first request to
the same group delivers all 43 response bytes. The existing payload-EOF control
still records a real failure and pauses the backend. Five focused cases pass.
Evidence is retained under `output/continuation-20261101/no-dial-circuit/`; exact
receipt and baseline references are in `CURRENT_STATE.md`. No workstation route,
live monitor or Geph process was exercised.

## 2026-10-31: one rejected circuit suspended unrelated Geph routes

The owned Geph handler already distinguished failed attempts with
`geph_attempt_failed`, but its common `suspend_geo_exit_backend` call did not use
that flag. A rejected OpenAI circuit therefore set the global `_geph_up=false`
and `hold_until=now+30s` without any dial. A healthy Steam route in a different
service group was then suppressed too. Retries during the hold do not extend it;
this is a cross-group false cooldown, not the registry's separate infinite-renewal
bug. The historical reconnect incidents are not attributed to either fixture.

The guarded in-memory handler draft on source7e6ec072e reproduced that exact
failure, while a positive control using the actual first-payload helper retained
the expected pause on EOF. Shared readiness/cooldown, health and cleanup helpers
are real in this fixture; backend streams and recovery are in memory, with
external-I/O, subprocess and persistence guards. Evidence is in
`output/continuation-20261031/remaining-scope/circuit-idle-ttl/admission-cooldown/`.
A third case starts with a not-ready backend: the old request adds a hold until
130s without dialing, and even the monitor's healthy-probe reducer at105s cannot
make an independent group usable. The fixed handler adds no hold and delivers the
full response. Both defect cases have retained old-source RED evidence. The
three cases plus the updated existing unready expectation pass;14 adjacent
failure/backoff/helper cases remain green. The fixture uses the actual reducer,
not a running monitor or a live probe. Independent review verified the frozen
source/log hashes in `implementation-verification.json`.

The narrow repair requires `geph_attempt_failed` at the common suspension call.
It retains the early external-Geph zero-payload branch and does not change the
separate synthetic circuit-failure recording on unready/draining admission.

## 2026-10-31: rejected retries kept an inactive route circuit alive

Both `spike/route_circuit_registry.py` and the shared Rust registry refreshed
`last_touched` whenever the reducer retained an entry. That included `Reject`
and `Ignore`: denied traffic or stale outcomes could prevent idle expiry despite
no new backend activity. An admitted half-open probe without a completion was
therefore retained indefinitely by clients retrying faster than the idle TTL.

The narrow repair refreshes activity only on `Allow` and `Record`. Two paired
Python/Rust regression cases cover denied retries after an abandoned permit and
an ignored completion against an open circuit. The Python cases fail on base
`b15879d8483e8d60fe0f1e07575c1688732da858` and pass after the repair; the18 existing
pure registry vectors and backward-clock refusal/state preservation still pass.
Rust compilation/testing is delegated to hosted CI.

A third causal regression calls the actual `tproxy.handle`, first-payload dial
and relay with in-memory streams. Explicit cancellation during the first read
closes both writers and releases session/task/counter ownership. Requests at
60000,120000,300000ms are denied without another dial; at301001ms the fixed
handler delivers the complete fixture response, while the old registry returns
no bytes. The production300000ms idle TTL is unchanged. Guards prohibit external
connections, DNS, subprocesses and account/config reads. Independent backend
health/cooldown reporting is stubbed: this proves registry/handler composition,
not general backend availability or an end-to-end connection to a remote server.

The identified explicit production task-cancellation caller is shutdown drain,
after which the daemon exits; closing a browser tab does not itself cancel this
handler. No evidence attributes historical user reconnects to this defect.
Immediate cancellation release and generation-safe late completions are separate
work. Source/evidence hashes, exact RED/GREEN commands and logs are retained in
`output/continuation-20261031/remaining-scope/circuit-idle-ttl/`.


## 2026-10-30: independent app-owned DoH after Xbox provider retirement

The replacement adapter retains DNS wireformat POST `/dns-query` with
`Accept`/`Content-Type: application/dns-message`. It connects to a fixed provider
IP while checking the provider's DNS hostname certificate and sending that name
as SNI/HTTP Host. Cloudflare's official [resolver addresses](https://developers.cloudflare.com/1.1.1.1/ip-addresses/)
and [wireformat endpoint](https://developers.cloudflare.com/1.1.1.1/encryption/dns-over-https/make-api-requests/dns-wireformat/)
support `1.1.1.1` with `cloudflare-dns.com`. Google's [fixed-IP migration guidance](https://developers.google.com/speed/public-dns/docs/doh/migration)
and [secure-transport guidance](https://developers.google.com/speed/public-dns/docs/secure-transports#tls_13_and_sni_for_ip_address_urls)
support `8.8.8.8` with `dns.google`; its [DoH API](https://developers.google.com/speed/public-dns/docs/doh)
uses `/dns-query`, while `/resolve` is a different JSON interface.

This is a configuration conclusion from official sources, not a new network
probe. [RFC 8484 section 5.2](https://www.rfc-editor.org/rfc/rfc8484#section-5.2)
permits earlier HTTP versions while recommending HTTP/2; this slice retains the
existing HTTP/1.1 adapter. Its existing cache lifetimes and per-operation socket
timeouts are unchanged. A strict whole-lookup deadline, full DNS parser/cache
hardening and later live endpoint qualification are separate claims.

These endpoints provide local address candidates only. Retirement also removes
provider recognition from system-DNS status and advances the automatic-Geph
cache to a version 2 authority envelope; merely replacing IP constants would leave
stale routes usable. The old `xbox_dns` proof stage cannot satisfy `app_dns`.
System DNS remains read-only, unobserved lookups remain neutral, and local
strategy winners and protected-local routing are preserved. The decision and
scope are in DECISIONS.md.

### Chromium runtime review 2026-10-30

The official [Stable release](https://chromereleases.googleblog.com/2026/10/stable-channel-update-for-desktop_02107719452.html)
and Chrome for Testing catalogs select 156.0.8078.80, revision 1706539. Evidence-only
CI41048890989/1 fetched the exact official mac-arm64 object (generation1793229146450866),
checked its 103982159-byte length and metadata consistency, then computed archive
SHA-256 `ea615baa2e9caf0d02d1898a6562b5f8fa9c35239707dae0f592178df5b986ac`.
The safely extracted arm64 executable hashes to
`febae66e849b516d551a7fd0434af84f7c7e688e93e43dbc1fb951bdc87ec869`.
License/ABOUT identity, exact version output, sandbox-enabled local JavaScript DOM
execution, owned-process cleanup and removal of the temporary archive/profile passed.

Fresh checksum-verified OSV Scanner 2.3.8 preserves the exact proposed generic package
but provides an empty ecosystem, so its mapping remains unsupported. No findings
were reported; this is explicitly **not vulnerability clearance**. The new exact
artifact review is bounded through November 13, retaining separate integrity-only
coverage and rejection of any scanner finding or identity mismatch. Package/source
pins and the browser-helper identity contract are synchronized; .31 assets are not
changed. Packaged observer/semantic/invisibility and final release gates remain.

Only the 9156-byte evidence artifact12973786970 was downloaded to the workstation.
Its run/head/merge-tree binding and scanner input/output hashes were independently
checked against head7930fb61e. Receipts: `output/continuation-20261030/chromium-review41048890989/`.
No browser, scanner or archive was installed or executed locally. Scoped source
checks passed: 36 runtime/audit/SBOM tests and 38 subcases; the subsequent exact
application block-buffer disposition also passed 22 audit tests/28 subcases.

### block-buffer applicability and publication admission, 2026-10-30

Fresh audit41046195000 reported GHSA-qwgh-2vcv-g2f7 for Geph's block-buffer
0.9.0 and 0.10.4. The [primary advisory](https://github.com/advisories/GHSA-qwgh-2vcv-g2f7)
describes a caught callback panic leaving a cursor embedded in block bytes corrupt;
the [upstream fix](https://github.com/RustCrypto/utils/pull/1487) guards that inline state.
The two exact older archives instead store a separate private `pos: usize` (0.9.0)
or `pos: u8` (0.10.4); neither contains `ReadBuffer`. Bytes passed to callbacks do
not include the cursor, and a callback panic preserves its earlier valid value.
The checked archive hashes match the Geph lock; the application lock also uses
the identical 0.10.4 archive:

- 0.9.0: `4152116fd6e9dadb291ae18fc1ec3575ed6d84c29642d97890f4b4a3417297e4`.
- 0.10.4: `3078c7629b62d3f0439517fa394996acacc5cbc91c5a20d8c658e77abd503a71`.

Independent static review supports not-affected for this documented mechanism,
not general immunity to defects. Two Geph records and one application record retain
visible exact package/version/advisory findings and require re-review by November 6. Other identities,
advisories and expiry still block. The RSA exceptions are unchanged. Evidence and
source snapshots: `output/continuation-20261030/pr426-audit41046195000/`.

The same audit exposed a separate publication defect. Preview .31 was published
October 30 with an October 26 report whose Chromium integrity-only entry expired
October 29. Its signed artifact identity and functional tests remain established;
current policy admission was not. The verifier checked expiry at the historical
report date, and the manual preflight checked RSA expiry but missed this entry.
New publication must separately enforce current UTC admission without rewriting
the original scan date or pretending to rescan new advisory data. The old runtime
review is not extended; a current official Chromium candidate is being qualified.

### Cancellation ownership and split chunk-size prefixes, 2026-10-30

Two independent defects from PR376 remained in main `a37cb6c5` after preview .31.
In `connection_race_io.py`, a selected stream was removed from the session before
awaiting loser cleanup. Caller cancellation during that wait prevented delivery
without closing the selected stream. Cancellation while awaiting one writer's close
could also skip remaining writers. Two event-controlled regressions fail against
the old source. One shielded cleanup task now owns shutdown, closes every known
writer before async waits and avoids re-cancelling a dialer already in cleanup.
The selected stream transfers to the caller only after shutdown succeeds; otherwise
it is closed. No new cleanup deadline or routing policy is introduced.

In `http_response_completion.py`, an EOF/timeout after chunk-size bytes `5\r`
was treated as malformed, although the LF can legally arrive in a later read.
The repair recognizes only a nonempty hexadecimal prefix with one trailing CR
as incomplete. It never calls that response complete; malformed sizes, unsupported
framing and locally truncated evidence retain their existing unknown classification.
A regression checks every proper prefix of a multi-chunk body under EOF and timeout,
plus complete and malformed controls. The bootstrap range classifier also covers
split size lines and malformed input.

Causal old-source failures: two cancellation cases and one chunk-prefix case.
Focused green: 17 adapter/probe, 11 parser and 30 bootstrap tests. The adapter suite
includes actual loopback TCP ownership/cleanup checks. Independent review found no
blocker. Evidence: `output/continuation-20261030/connection-race/`, `chunked-prefix/`
and `transport-review.md`. These are source-level proofs; they do not establish the
cause of historical Codex reconnects, memory growth, or any particular website failure.

### Native Quit reached an unclassified process census, 2026-10-26

Main CI40319062696 (source `4ddfaf624e4f1ae1d439761bfd2933fa9e1a61d7`)
passed native Cancel, root-lock failure and partial-Geph-cleanup failure. During
`menu_stop_and_quit`, authorization was submitted once, the prompt disappeared,
and no authorization uncertainty or transient error was recorded. Product stop
then reported `root process census is unknown after bootout`; the tray correctly
retained `stopping` and did not claim successful exit. The preceding partial-stop
case had already proven the root job absent, so this message does not establish
that a new bootout caused the unknown observation. The old census returned only
`None`; its exact failure branch and raw process snapshot were not retained.
Evidence: `output/readiness-preflight-20261026/native-auth-observation/main423/`.

A separate source-backed defect is reproducible: both process parsers reject
Darwin's legal initial `?` state. The full census rejects such a row even for a
foreign UID before filtering ownership. Apple adv_cmds commit
`6bed8737a34dbb54782a18f47dccf933a9967a12` defines this scheduling state in
[tasks.c](https://github.com/apple-oss-distributions/adv_cmds/blob/6bed8737a34dbb54782a18f47dccf933a9967a12/ps/tasks.c#L45),
continues printing after a task-info failure in
[ps.c](https://github.com/apple-oss-distributions/adv_cmds/blob/6bed8737a34dbb54782a18f47dccf933a9967a12/ps/ps.c#L703),
and appends modifiers after the initial state in
[print.c](https://github.com/apple-oss-distributions/adv_cmds/blob/6bed8737a34dbb54782a18f47dccf933a9967a12/ps/print.c#L444).
Unknown scheduling does not erase a known UID, absolute command or owned-runtime
identity. It also does not prove process absence.

Apple separately falls back to `(p_comm)` when argument lookup fails after the
process snapshot. That name alone cannot distinguish an owned runtime from a
foreign process. One bounded fresh full census may resolve this race; persistent
ambiguity must remain failure, with no signal based on the unknown sample.
Malformed output, permission errors, missing self and duplicate PIDs remain
untrusted. Diagnostics must retain only a fixed reason and bounded metadata,
never arguments or raw stderr. Multiline arguments are not an established cause:
Apple applies `strvis` with `VIS_NL`/`VIS_TAB` before printing the command.

The parser defect and snapshot race are concrete repair targets, not proof of
which `None` branch occurred in main CI. Fresh native qualification remains
required; this finding does not resolve the user's Codex403 incident.

### Installed-route sentinel isolation failed before the outage, 2026-10-26

Protected run40295745334 used the authenticated main94e488785 candidate. Its
first root HTTPS control to the fixture's IPv6 alias returned without any
sentinel TCP accept or HTTP request. The generic failure omitted whether the
client returned `owned` or `closed`; it cannot establish which route completed.
Timeout, certificate verification and connection refusal would have raised a
different error, so there is no evidence that the sentinel's TLS certificate
caused this failure. The backend-outage probes never ran. Both fixture and
coordinator cleanup passed; the soak did not run.

The fixture relied on root socket-owner matching on outbound lo0, a packet tag,
and a tagged inbound `no rdr` rule. Static PF/XNU review had supported syntax
and ordering, but no real macOS positive control had qualified that topology.
The failed control exposes that missing test boundary. The evidence does not
show that loopback strips tags or identify an error in production routing.

The repair isolates the test by source address at one owned destination/port:
console probes bind `::1`; an exact alias-to-alias exception permits the root
control and daemon fallback. A real no-account PF preflight must verify kernel
source selection, direct delivery, console capture/NATLOOK and root forwarding
before another protected run. The disabled-Geph positive control remains
mandatory. Production PF rules and user network settings are unchanged.

PR422 merged as `e1ae2c6e6f7cb639e260467bd743f0b9025c0cc0`, tree-equal to its
fully green PR. Actual native PF preflight passed in both PR CI40299464400 and
main CI40301843338: unbound root direct/forward controls used the owned alias,
console capture from `::1` produced the exact original destination through
production NATLOOK, and both sentinel deliveries and cleanup were observed.
Main CI later failed an unrelated native authorization observation. Therefore
the topology is qualified, but no second protected Geph run has occurred.
Receipts: `output/readiness-preflight-20261026/{pr422,main422}/native-pf-proof.json`.

Evidence: `output/readiness-preflight-20261026/run-40295745334-readiness.log`.
The independent native-root update run40295788607 passed commit and forced
crash/rollback with exact pair identities and clean teardown; it does not
qualify the failed route scenario or public auto-update.

### Owned Geph selection changed during health outages, 2026-10-25

The installed `1f3ddcfb6` and the inspected PR415 `658b3018f` share the relevant
`_handle_impl` geo-exit block. Before this change, only a request that actually
attempted owned Geph and failed before receiving a target byte could take the
existing no-system-fallback path. Cooldown, circuit rejection, restart drain,
not-ready state and loss of transient ownership could instead reach
`_try_system_geo_connect`. `probe_geph` can clear `_geph_owned` while retaining a
last-known port; those health fields therefore cannot represent saved opt-in.
The old traffic contract explicitly expected cooldown to use the system route.
This work changes that product policy; it is not an accidental regression in
that test or a proven explanation of the user's exact HTTP403.

The final handler cases fail **9/9** on the old routing block while four
disabled/unconfigured/global-off/external fallback cases pass. The
failure was observable: the fake system endpoint received the retained first
flight, or lost ownership selected the unverified external-style Geph path.
A success → empty response → cooldown (with identity cleared) → ready sequence
now uses a real numeric-loopback TCP upstream, verifies each original
ClientHello, and returns through owned Geph after recovery. Only the failed
attempt requests one existing recovery; a held request neither retries nor
extends cooldown. A first payload followed by disconnect is not replayed.
The core matrix runs with and without saved opt-in, including Discord, YouTube,
direct and user-managed Smart DNS routes. Configuration cases cover explicit
disable/re-enable, removal, unreadable data, temporary console absence, another
console user, symlink/FIFO/writable/foreign-owner and oversized files.

`owned_geph_route_required` now obtains selection from the existing `geph.json`
preference rather than readiness fields. A single locked last-observed choice
preserves an already-confirmed selection on an unknown read; it is not a
route-learning cache and creates no persistent state. `geph_backend.read_enabled`
performs bounded descriptor-based reads and reports missing versus unknown
separately. Deeply nested JSON below the size cap also returns unknown: its
`RecursionError` reproduced before the follow-up catch and can no longer escape
into the monitor/handler. It reads no credential store and emits no config
contents. The
monitor message and route-health event distinguish retention from optional
system fallback. Existing first-payload recovery, circuit deadlines and
committed-stream handling are unchanged.

Integration with PR415 main `2210366fa` preserves Smart DNS's neutral result
when resolution was not observed, including no health penalty or consumed
half-open permit. Geph selection and identity are sampled after that await.
The integrated traffic/config/documentation tests pass 118 cases; the focused
Geph/geo/monitor and affected DNS selection passes 147 cases (445 deselected).

Evidence is under `output/geph-route-continuity-20261025/` in worktree
`codex/geph-route-continuity`; `green-integrated-*.log` and `verification.json`
record the combined source checks. No local build, installation,
account request or live routing change was made. The user's external Geph was
left running. The reported ARN Ray was not located in readable local evidence;
a Geph exit server address is not proof of HTTP egress, and the differing client
addresses in nearby errors are only a causal lead. This fix cannot qualify
browser behavior or promise that an exit's reputation/region will avoid 403.

### Supplemental DNS stall and current browser evidence, 2026-10-23

`resolve_connection_ips` waited for unbounded in-process `getaddrinfo` when a
local-bypass host already had DoH answers and an original destination. A blocked
system resolver therefore delayed the connection before its local strategy
ladder could run. The causal test fails for both YouTube and Discord on the old
path. The repair reuses the existing killable `dscacheutil` child and one absolute
1.5-second budget, including executor queue time. Healthy lookups return promptly;
a stalled supplemental lookup may still add up to that budget. DoH, system and
original-destination ordering is preserved; routing policy is unchanged.

Supplemental work uses the existing 64-worker capacity. Its admission is held
until the concurrent future actually completes: cancelling a queued future
would release admission while its executor WorkItem remains queued. A shielded
waiter can time out or cancel without creating that queue-growth loophole;
expired work exits on dequeue without launching a child. Tests exercise an
actual occupied executor and an inert child that times out and is reaped.
The initial 34-test result and both causal failures are retained in
`output/network-followup-20261023/dns-stall-receipt.json`.

The shared resolver also feeds Smart DNS. Admission exhaustion or child timeout
means the lookup was not observed, rather than a completed empty answer. Its
neutral result preserves Smart DNS health and does not consume a half-open
circuit permit; actual empty answers and failed probes still count as failures.
A causal pressure test exposed the original conflation. The follow-up passes
38 resolver/canary checks and 19 traffic contracts, including recovery after
capacity returns. Receipt:
`output/network-followup-20261023/smart-dns-admission-receipt.json`.

This is a post-connect defect, not proof of the historical Safari error: a
browser that cannot resolve its host has not yet opened the TCP connection
intercepted by Slipstream. On the installed, unchanged source `1f3ddcfb6`, system
DNS returned YouTube and ChatGPT addresses. A fresh physical Safari tab loaded
YouTube with visible thumbnails and played a short, with the seek position
advancing from 24% to 54%. External Geph was present and left untouched. This
observation neither isolates the route nor qualifies the new source patch.
Retained scope: `output/network-incidents-20261023/browser-observation.json`.

The Codex screenshot contains an actual HTTP403, which must remain separate
from DNS failure and TCP truncation. Reviewed `chatgpt.com` policy alone does
not identify the backend used for that response. Transport/TLS canaries and
receipt of payload bytes do not establish HTTP success. Retained logs do not
match that screenshot's Ray ID; its exact route and rejection cause remain
unknown. Do not change certificates, globally reroute traffic, or call this
incident repaired on the strength of a healthy transport probe.

### ctutils constant-time repair, 2026-10-23

PR415 audit39953414800 found one blocking advisory on the unchanged Geph r2
graph: [RUSTSEC-2026-0385](https://github.com/RustSec/advisory-db/blob/main/crates/ctutils/RUSTSEC-2026-0385.md)
was published on October 23. Its `ctutils 0.4.3` mask conversions can produce
secret-dependent branches; additional u128 comparison issues affect 32-bit
targets. This is a dependency defect, not evidence for the historical Safari
or Codex connection failures. Exact Geph exploitability has not been established.

The minimum fixed version is 0.4.4. Its downloaded crate matches the official
[registry index](https://github.com/rust-lang/crates.io-index/blob/master/ct/ut/ctutils)
SHA-256 `12218662ccac37d9714f2191252553d67585b97df8c839cbe49e0bde278dc865`.
The version is not yanked; dependencies, features and Rust 1.87 requirement
are unchanged. `digest 0.11.3` accepts `ctutils ^0.4`; both Apple-target locked
metadata resolutions pass. The parsed lock changes only this package's version
and checksum; the package count remains 502 and all other entries and edges
are preserved.

Geph 0.4.3-r3 keeps the upstream crate and all 13 source edits. SOURCE SHA-256
is `de39d92abd79787d432bcd45f074398f91dbbf3baa843401b90f7bcbb1b36286`;
lock SHA-256 is `c941a26c6fd308f0057544166c153945ecd54456507a836c155dff8877d5e4f0`.
The six-package RSA reverse closure and its 65-package forward closure remain
identical; ctutils is in neither. The two existing RSA review reasons are
rebound to these exact identities, preserving every exception, expiry, scanner
and rule. In particular, the RSA expiry remains October 30. A separate exact
policy/source pair admits this transition; historical pairs cannot be mixed.

The source-transition regression rejects the unrecognised pair before that
binding is added. All 70 focused source, policy, scope and SBOM tests then pass;
canonical extraction and transition verification also pass. One fresh local
OSV 2.3.8 scan covers all 423 package identities with zero blocking findings,
the same two RSA exceptions and three informational notices. The additional
notice, RUSTSEC-2026-0386 on tokio 1.53.2, is retained as `unsound` under the
existing informational policy. Its reachability is not assessed here and
remains a separate open review. ctutils no longer appears in the findings.
The bounded scan used 48.39 MiB peak footprint and 3.58 seconds.

Evidence is retained in `output/ctutils-constant-time-20261023/`. This local
scan binds the recorded working inputs and base SHA; it is not exact-commit
CI or native/runtime qualification. Fresh required PR audits and the post-merge
immutable r3 producer/consumer gates remain necessary. No producer, installation
or workstation network change was performed for this repair.

### emSign trust-store and RSA client review, 2026-10-23

PR412 audit39837144381 found certifi 2026.6.17
([GHSA-6q48-6c7w-9gw2](https://github.com/advisories/GHSA-6q48-6c7w-9gw2)),
rustls-webpki 0.103.15
([RUSTSEC-2026-0382](https://rustsec.org/advisories/RUSTSEC-2026-0382.html))
and webpki-roots 1.0.9
([RUSTSEC-2026-0381](https://rustsec.org/advisories/RUSTSEC-2026-0381.html)).
The repair pins 2026.10.19, 0.103.16 and 1.0.10 respectively. All three Python
locks and both affected Rust locks are updated. The other four tracked Cargo
locks contain none of these packages. Registry metadata and downloaded
archives match the committed checksums; unrelated package entries and edges
remain unchanged.

The Python bundle authenticates payload probes, installation HTTPS checks and
audit downloads. App reqwest authenticates release metadata/archive requests,
in addition to the unchanged archive signature checks. Geph reqwest consumers
include HTTP/fronted/Lambda broker requests, metadata and updates. Its native
TLS transport is a separate backend, outside this WebPKI fix.

Actual bundle checks reject the removed emSign ECC Root CA-G3, accepted by the
old bundle, and continue accepting unaffected emSign G1/C1/C3 roots. Python
CERT_REQUIRED and hostname verification remain enabled. These checks establish
the trust-store change, not a forged-intermediate exploit or installed-app
result. Geph source, CLI, credentials, routing and session edits are unchanged.

#### RSA client review 2026-10-23

The two rsa 0.8.2 exceptions expired on October 22. A fresh independent review
checked the canonical Geph archive and 13 edits, all 41 client Rust files and
five dependency archives. The complete reverse closure is rsa ->
blind-rsa-signatures -> mizaru2 -> geph5-broker-protocol -> geph5-misc-rpc,
plus their direct client edges. All six package entries are unchanged by this
repair. Broker/config/RPC/cache inputs enter public-key decoding, blinding,
finalization and verification; they do not construct/import RsaPrivateKey or
call private signing/decryption/precomputation. The blinding-factor `Secret`
is distinct from `SecretKey(RsaPrivateKey)`. The conclusion does not rely on
trusting broker-supplied bytes. Private APIs remain present in dependency
source, and their elimination from the binary is not claimed.

The renewed exceptions cover only CVE-2023-49092 and CVE-2026-21895 through
2026-10-30. Revision 2 SOURCE SHA-256 is
`387ddab282548377b2e35d0d2c6fdb5c81a23436de87fc631b6bbb41323f1a1e`;
lock SHA-256 is
`440c8b8156443144f6528ebc4be3613338ba84d3856f623f3aa4ce04512feffe`.
The transition guard binds these identities and both complete policies.
General RSA safety, constant-time blinding and installed behavior are not
established. Fresh audits and the immutable native vendor release remain
required. Local supplemental evidence is retained by Codex Security under
`findings/emsign-trust-store-repair.md` for this physical checkout.

### Quinn dependency review 2026-10-15

PR388 audit run 38725912548 reached the app scan at commit `0bcfc5d70` and
reported five blocking advisories. One local replay of the exact committed
inputs, using offline locked metadata for `aarch64-apple-darwin` and the
policy-pinned OSV 2.3.8 scanner, identified all five on `quinn-proto 0.11.16`:

| RustSec advisory | GitHub alias | Fixed version reported by OSV |
|---|---|---|
| [RUSTSEC-2026-0338](https://rustsec.org/advisories/RUSTSEC-2026-0338.html) | GHSA-465w-v9q3-7j98 | 0.11.18 |
| [RUSTSEC-2026-0339](https://rustsec.org/advisories/RUSTSEC-2026-0339.html) | GHSA-hmxj-32vh-65vr | 0.11.17 |
| [RUSTSEC-2026-0340](https://rustsec.org/advisories/RUSTSEC-2026-0340.html) | GHSA-3g6h-r5qx-f6hq | 0.11.18 |
| [RUSTSEC-2026-0341](https://rustsec.org/advisories/RUSTSEC-2026-0341.html) | GHSA-qfwj-vfxf-92j2 | 0.11.17 |
| [RUSTSEC-2026-0342](https://rustsec.org/advisories/RUSTSEC-2026-0342.html) | GHSA-2hv7-gw8g-gpq5 | 0.11.17 |

The repair reuses only the `quinn-proto 0.11.18` version/checksum from PR386
commit `4360003ca`: the cached registry archive matches SHA-256
`a9746dbde176634f4f2f1faf2404e30a31b2bc1e9cafb5329c95d8177a18c9fc`.
Parsed lock comparison confirms no other field changed; `rustls 0.23.46` and
the `quinn 0.11.11` wrapper remain pinned. Offline locked metadata succeeds.

One fresh scan after this repair, bounded to 60 seconds/300 MiB, reports
zero blocking findings and the same five informational unmaintained notices.
Both scans cover 361 exact package identities plus one integrity-only Chromium
identity. The sole inventory change is `quinn-proto 0.11.16 -> 0.11.18`; strict
report validation passes. Raw responses, input hashes, lock comparison and
resource receipts are retained under
`output/pr388-ci-0bcfc5d70/{local-app-replay,local-app-quinn-fix}/`.
This is local dependency evidence, not a committed CI, compiled-app or runtime
qualification. Chromium remains integrity-only, and the app report covers
vendored components at top level; their separate gates still apply.

### RSA client review 2026-10-15

The two exact `rsa 0.8.2` exceptions for CVE-2023-49092 and CVE-2026-21895
are renewed through 2026-10-22 following a fresh static reachability review of
Geph 0.4.3. The reviewed inputs are SOURCE SHA-256
`843b3bf0a1f59bf7ddc0221500c59b97230ae3c9130949789385b70a7bcca3fe`
and Cargo.lock SHA-256
`5ee1bccd3f2f063898adc002d56b0df61ca068c581e7f32ca00cd564854dff5d`,
with `aws_lambda` on both Apple targets. No other exception is renewed by this
decision, and RSA remains in the dependency graph.

The canonical Geph archive and all 13 SOURCE edits were checked by hash. The
review searched all 41 Rust files and traced the complete RSA reverse-dependency
closure.
Five dependency archives matched the lock and the inspected source bytes.
The client uses public-key parsing, blinding, finalization and verification in
`auth.rs` and `bw_token.rs`. Broker-protocol, misc-rpc, configuration and RPC/cache
DTOs provide no caller or deserialization path for RSA private-key operations.
Private APIs remain in the dependency source; their removal from the binary
is not claimed.

The retained primary [RustSec advisory](https://rustsec.org/advisories/RUSTSEC-2023-0071.html)
describes private-key recovery through observable timing. The client paths
do not enter private-key signing or decryption. The retained
[RustCrypto advisory](https://github.com/RustCrypto/RSA/security/advisories/GHSA-9c48-w39g-hm26)
describes a panic when constructing a private key with a prime equal to one.
Client DER parsing constructs only `RsaPublicKey`; it does not reach
`RsaPrivateKey::from_components` or its private-key precomputation.

Evidence and exact input hashes are retained in
`output/minimal-geph-source-20261015/rsa-reachability.md`. This review used saved
primary descriptions and ran no compiler, scanner, network or account operation.
It does not establish constant-time blinding arithmetic, general cryptographic
safety or installed-artifact behavior. Re-review is required when the source,
dependencies or client role changes. These exceptions do not require the
separate native SQLite/source-owned migration. **A fresh CI dependency scan has
not yet passed; release qualification remains open.**

### Chromium runtime review 2026-10-15

The bundled mac-arm64 headless runtime moves from151.0.7922.77 to the exact
Chrome for Testing Stable155.0.8059.79, revision1697595, in Google's
[official catalog](https://googlechromelabs.github.io/chrome-for-testing/last-known-good-versions-with-downloads.json)
retrieved on15October (catalog timestamp14October). The official ZIP is
102390341bytes, SHA-256
`5f51504ead3d41815111cd73e79c4979df3a4e6aedc7cf6fe2b042ae037363b5`.
The existing materializer verified the archive and preserved its license/ABOUT;
the arm64 executable SHA-256 is
`30d40266569d5ad10647f0447c509cb3d82601850a89b16989c80a79061c1722`.
The app's runtime verification constants and exact-identity fixtures change
with SOURCE. Hosted full-Chrome qualification pins are a different artifact
and are unchanged.

A fresh checksum-verified OSV2.3.8 invocation against a clearly labelled
one-package SPDX fixture retains this exact generic name/version with an empty
ecosystem and explicitly reports it as unscannable. It emits no vulnerability
field for that row. This demonstrates the scanner coverage gap; it does not
establish that Chromium has no vulnerabilities. The existing integrity-only
contract accepts this exact artifact through2026-10-29 with that residual
coverage gap explicitly recorded, followed by review of current Stable and
scanner support. Vulnerable/inconsistent rows still reject; scanner-covered and
integrity-only counts remain separate. No claim about all historical CVEs or
complete-app dependency acceptance follows from this decision.

Retained evidence: `output/chromium-stable-20261015/receipt.json` and
`osv-mapping/verification.json`. The mapping check ran once in1.233seconds,
24.53MiB peak, without another download. Installed app, physical browser and
release qualification remain separate gates.

The actual new runtime also passed the localhost CDP behavior harness using
production arguments with its browser sandbox enabled: HTML, CSS, JavaScript
and an image completed; a deliberately truncated document produced
`net::ERR_CONTENT_LENGTH_MISMATCH`, no loadingFinished and no complete-page
classification. The run took 8.537 seconds with 172.17 MiB peak RSS and no
surviving processes. Evidence is in `behavior-v3/` under the same directory.
Two earlier harness launches failed before page assertions because of an
additional sandbox-exec wrapper absent from production; neither qualifies as
a runtime behavior result. No physical Chrome/Safari or installed app was changed.

Updated: 2026-08-22

Purpose: keep a compact record of routing research, graph-tool status, and
safe follow-ups. This is an engineering note, not user-facing documentation.

## Findings Index

| Date | Topic | Status | Decision | Next action |
|---|---|---|---|---|
| 2026-08-22 | Sequential protected workflows duplicate account authentication | Root cause proven; single-session release gate in preparation | Exact main `c8c4c425e0488479686d76265b5eec3db133d202` passed CI `32589384708`, audit `32589384714`, and standalone owned-Geph run `32590027895`. Readiness `32590146466` then created a second ephemeral Keychain/config/process on a different hosted runner. Its first `get_connect_token` and one bounded retry both returned the already-classified daily rate limit before SafariDriver or any matrix browser started; artifact `9480105795` contains only exit marker `125`. Passing a Geph cache/token between runners would persist reusable authentication material and is rejected. The safe composition keeps one Geph lifecycle process inside `release-readiness.yml`, runs the existing deterministic Chromium semantic gate and fixed Safari/Chrome matrix before releasing it, proves cleanup, then runs the independent invisibility soak. Separate qualification and readiness proofs share one exact protected workflow attempt. | Merge only after local/PR verification, obtain a fresh exact-main candidate, and dispatch one combined readiness run. Do not run the explicit standalone diagnostic on a UTC day reserved for release qualification. |
| 2026-08-22 | Obscura as a proposed CAPTCHA/rate-limit fallback | Not applicable to the broker failure; optional diagnostic only | The reviewed upstream repository describes Obscura as a Rust/V8 headless browser with CDP, rendering, stealth, and optional HTTP/SOCKS proxy input. It does not provide a geo-exit network path or an account-backed Slipstream-owned proxy. It therefore cannot repair `get_connect_token` rate limiting or replace Safari/Chrome/product-route evidence. It may later provide one additional browser comparison for CAPTCHA triage, but a different rendering result cannot authorize routing or publication. | Keep Obscura out of the `.23` release-critical path. If evaluated later, pin source/binary provenance and treat its result as non-gating targeted diagnostics only. |
| 2026-08-22 | Live-site release-readiness false positive and masked Weather state | Narrow harness correction in preparation; routing/product code unchanged | Protected readiness `32572723728` proved the earlier Safari/Chrome lifecycle correction: Aikido and Capacitor were usable in both browsers, while XPersonatoy and Weather reached their exact host deadlines in both browsers. In one bounded direct XPersonatoy observation, the generic `captcha` marker that made the detector non-passing occurred only in a dormant script on an otherwise StarrToy-shaped document. The harness had searched raw Safari source and raw Chrome DOM alike, so generic marker presence alone was not a visible challenge. Retain strong raw challenge markers; derive one fixed `captcha` boolean only from visible page text or a visibility-gated CAPTCHA widget, without retaining DOM or text. Weather's `readyState != complete` was the first blocker and concealed whether the fixed title, visible body, protocol, and content conditions were ready. Preserve all conditions and report a new terminal `readiness_document_pending_semantic_ready` only when those conditions pass but the document remains pending. No route, deadline, control, host, or browser rule changes. | Validate the focused harness tests and PR checks, merge only after review, build a new exact-main candidate, then perform one protected owned-Geph qualification and one readiness for that changed candidate. Do not retry unchanged `111000c`. |
| 2026-08-20 | Reviewed `geph5-client` 0.3.9 transition | Source, dependency, arm64 build, and compatibility review green; universal and live gates open | PR #280 pins crates.io SHA-256 `6d1d641b2548eab0b4e0e73b6bff4961a1faaab1c333c23d4795e6960cdf11eb` and reviewed lock SHA-256 `31458e3754c4353c43aabd6813e77a523fd10451942f930811260eff9101bd3a`. The dual-target 484-package graph has zero blocking advisories and resolves the fixable branch to `h2 0.4.17`; residual `h2 0.3.27` remains an exact reviewed exception. CLI, generated YAML fields, AWS transport, loopback SOCKS bind, authentication, and control protocol remain compatible. The useful runtime change preserves responses after a client half-close. It does not make an open SOCKS listener payload-ready, and SOCKS IPv6 literals remain unsupported; exact hostnames continue to be required for that path. | Prefer 0.3.9-r1 over the lower-delta 0.3.0-r2 only after universal build, generated-config startup, stable successor plus payload canary, owned-Geph restart, and protected live routing gates pass. Keep 0.3.0-r2 as fallback if those gates regress. |
| 2026-08-20 | Geph `priority_race` keys are millisecond start delays | Reviewed 0.3.0 and 0.3.9 sources are byte-identical in this behavior | `priority_race.rs` converts each map key with `Duration::from_millis`, sleeps that delay, then enters `race_ok`. Slipstream therefore starts the unpinned fronted source at 0 ms, the pinned fronted source at 300 ms, and AWS Lambda at 1500 ms. The old Rust comment incorrectly called AWS the high-first primary; runtime ordering was already the delay-based first-success race. | Correct the comment without changing the reviewed broker configuration during the 0.3.9 transition. Treat future key edits as start-delay changes and requalify owned-Geph payload and latency. |
| 2026-08-13 | Deterministic macOS IPv6 PF/NATLOOK fixture | Local full Python regression green; disposable kernel proof pending | Two seemingly plausible targets did not prove the production-family redirect: a static scoped link-local address depended on a neighbor, while an address assigned to the Mac itself remained a scoped local identity and did not traverse the inbound `rdr on lo0` path. The gate now transactionally owns one fixed RFC3849 `/128` alias on `lo0`. Before mutation it requires the address absent globally, rejects an existing `lo0` route, and records the exact `lo0` IPv6 set; after the probe it removes only that alias and requires the address absent, route snapshot restored, and IPv6 set byte-for-byte equivalent after canonicalization. Partial add, collision, verification exception, cleanup failure, and probe exception all fail closed. This live packet proof covers `inet6` loopback `rdr` plus DIOCNATLOOK; the non-`lo0` IPv6 `route-to` branch remains an exact loaded-rule/static assertion. | Run the high-port smoke on a disposable macOS runner. Do not claim external IPv6 `route-to` packet proof from the alias fixture or weaken the required cleanup evidence. |
| 2026-08-13 | Four browser-visible failure classes and invisible macOS recovery | P0 implementation locally green; exact candidate gates open | The `.22` workstation exposed separate failures: a reviewed Geph route lost after first-payload timeout (`xpersonatoy.com` in Safari), an original navigation that stayed pending while a synthetic tab was unrelated (`app.aikido.dev`), a complete regional denial (`weather.com`), and a sparse security-edge denial (`capacitorjs.com`). Live logs also proved 271 worker jobs, 184 GUI Chrome PIDs, and a 51-second health-publication gap while the daemon stayed alive. The branch removes the Aqua/installed-Chrome idle path, adds dual-stack PF/NATLOOK and QUIC v2 observation, fail-closed owned-Geph successor recovery, signed foreground browser provenance, exact-host RoutePreflightV1, strict denial/incomplete evidence, transient critical-JS range comparison, an app-bundled pinned headless shell, and an independent heartbeat. The ordinary/known path stays browser-free; one raw timeout never learns. Codebase-memory discovery again returned `Transport closed`, so this pass used the documented narrow `rtk` fallback. | Require the immutable exact-main candidate, real normal-Chrome and Safari live results, protected IPv4/IPv6 TCP plus QUIC v1/v2 mechanics, and a measured 30-minute zero-window/Dock/focus/process soak before publishing or installing `.23`. |
| 2026-08-12 | Reviewed geo-exit site bypassed TCP routing over QUIC | Local correction passed full regression plus a real tray/browser transaction and rolled back exactly | Pending-navigation transaction `AD279B68-AE05-46D1-8BF2-E4919D7727D1` proved a late TCP route advance cannot rescue Chrome after partial HTTP headers commit the document. After adding the repeatedly qualified `xpersonatoy.com` suffix to shared Python/Rust geo-exit policy, transaction `76910DF2-B1D4-4DF6-AC4A-89D185ABEB50` still stalled in ordinary Chrome even though installed policy selected Geph and direct owned SOCKS returned HTTP 200 with 1,116,446 bytes in 2.4 seconds. The same Chrome completed only when QUIC was disabled, isolating UDP/443 bypass. The bounded correction decrypts only standardized public QUIC v1 Initial CRYPTO, extracts SNI, reuses the active classifier, and sends Version Negotiation only for `geo_exit`. Transaction `AC4ADF6E-A636-4980-A307-9CF0C9512A70` then logged the exact TCP fallback and ordinary Chrome completed over h2 with `readyState=complete`, StarrToy content, and a 1,089,537-byte DOM; tray, private PF, and owned Geph remained healthy. Unknown/protected QUIC is unchanged, and rollback restored the previous app and removed root runtime. Full local verification passes 1,208 Python tests plus 54 subtests, 101 tray tests, 35 core tests, Clippy, format, continuity, and diff checks. | Merge only with green PR checks, require exact-main CI/audit/Windows plus one protected qualification, and install only that exact artifact for final tray/ordinary-Chrome smoke before release. |
| 2026-08-12 | Hidden ordinary-Chrome observer confused response headers with completed document | Root observer correction focused-green; real-browser proof open | PR #337 merged as exact main `684ba0767b407a87e8a449f0999b799cee410c4d`; all PR, exact-main, audit, native Windows, and protected gates passed, and protected artifact `9141025574` passed checksum and ZIP integrity. Controlled install `7CA316C7-B043-49FF-BE20-3C181B50D7CA` nevertheless timed out on the first real `xpersonatoy.com` smoke and rolled back exactly. Privacy-safe binding diagnostics in local transactions `9803CFE4-3FFC-4901-B858-04B101F4399F` and `9372D344-5999-4214-8AC6-DBCF8AB4A955` proved the worker emitted its terminal result immediately after `Network.responseReceived`: headers existed, but neither the document body nor the original exact relay had completed. Because the daemon correctly consumed terminal evidence without a route effect, the local ladder never advanced to independently confirmed owned Geph. The correction ignores response headers, requires `Network.loadingFinished` for terminal success, and reports the same document as pending after the existing eight-second bound. It adds no refresh loop, cooldown, hostname rule, route shortcut, or privacy field. Diagnostic transaction `41E16A97-5F43-4DED-943A-6D21426E6D9A` was rolled back; the old app hashes are restored and the root daemon/TCP/1080 remain absent. The separate source-install five-second dependency-command timeout remains a dev-only issue and is not mixed into this runtime correction. | Build the corrected app and run one controlled real Chrome transaction. If `xpersonatoy.com` completes, run full validation and land a small PR; then require exact-main/protected gates and perform the final installed-tray macOS qualification using only that exact artifact. |
| 2026-08-12 | Protected artifact failed the first real macOS headed-browser smoke | Exact rollback complete; narrow product correction locally green | Controlled transaction `B1D007CB-B8FA-4F6A-9C2A-622F18D122BC` installed only artifact `9137909918` and reached an active root daemon, but isolated headed branded Chrome left `xpersonatoy.com` uncommitted for 75 seconds. The automatic rollback restored the previous app hash, removed Slipstream's root listener/daemon/PF state, kept owned-Geph PID `76069`, and preserved DNS, proxy/PAC, and default route. A passive repeat observed the worker's real launchd transition through `xpcproxy` and a briefly root-observed exact command before console UID `502`, plus terminal headless observations and expired `claimed_job_invalid` retries while the ordinary headed navigation stayed pending. Production worker Chrome therefore must match the ordinary browser's rendering surface without showing a window: keep the existing LaunchServices `open -j`, sandbox, clean profile, disabled extensions/QUIC, exact Google signature, bounded observation, and cleanup, but omit `--headless`. The launcher may wait within its existing five-second start deadline for the exact xpcproxy/root-to-console transition, but never accept a wrong UID or command. Local verification passes 1,199 tests plus 54 subtests, 96 Rust tests, an arm64 build/signature check, and a packaged hidden-worker result in 12,712 ms with no visible window or sandbox disablement. The codebase graph again returned `Transport closed`, so source discovery used the documented narrow fallback. | Review and merge `codex/macos-hidden-browser-worker` only after every required check. Then require exact-main CI/audit/native Windows and a fresh protected exact-artifact run before another controlled Mac install; put `xpersonatoy.com` first and roll back on the first failed smoke. |
| 2026-08-12 | Protected extensionless automatic browser path | Qualified on exact main; artifact uninstalled | PR #335 merged the immutable-attestation sequencing correction as `fcbcedaa4e812e5080a00ce3d7f4bb8e89c6aff5` after exact-head review, six green PR checks, and green exact-main CI `31587057669`, audit `31587057685`, and native Windows run `31587057755`. Protected run `31587594114` passed `original -> worker -> original`; worker start was 17,087 ms, exact original retry 28,899 ms, and styled completion 25,713 ms with one CSS, JavaScript, image, and ready callback, extensions disabled, no manual reload, and clean worker cleanup. All three unpacked semantic scenarios also completed their exact reload/resource contracts, including one pending-navigation v3 signal. Owned Geph returned 67,973-byte Steam HTTP 200 payloads initially, trayless, and recovered; its external listener was preserved. Final root daemon, user state, keychain, runtime, sockets, manifests, and private PF anchor were absent, and system network state was not mutated. Artifact `9137909918` has GitHub digest `sha256:9348c6a2d36e718edc4bc905bbb94b622b7c547d7605decebee6136ede7d00df`; the contained release ZIP SHA-256 is `1fbd3ff7da2143396cc45292217c5692c18783910c4897308d9e4f767103a9ab`, and both its recorded checksum and `unzip -t` pass. | Merge evidence-only PR #336 with exact-head review and all six checks. Do not repeat this protected run or install during the docs transaction. A later controlled workstation transaction may use only artifact `9137909918` and must preserve every external owner plus roll back on the first failed required smoke. |
| 2026-08-12 | Protected automatic-browser restart crossed the immutable install-attestation PID boundary | Failed closed on exact main; qualification-only correction in PR #335 | PR #334 merged as `a49e0fc82018569daf7cbccff0972d8408415bb7` after exact-head review, six green PR checks, and green exact-main CI `31584859058`, audit `31584858959`, and native Windows run `31584859039`. Its sole protected run `31585408666` passed the exact build/signature checks, daemon-free boundary, account-backed owned-Geph lifecycle and payload, external-listener preservation, and always-run system cleanup. The combined qualification then failed before browser launch with `launchd attestation mismatch`: the installer had correctly attested initial PID `27124`, while the harness deliberately replaced that daemon to inject the frozen disposable browser environment and then asked the immutable install record to equal the new runtime PID. No product defect, artifact, workstation change, or external-owner mutation was accepted. The correction validates the full install payload and attestation before the intentional restart, then verifies the fresh replacement PID against the exact installed command after bootstrap. It neither rewrites attestation nor changes product code. The codebase graph was retried first and returned `Transport closed`; bounded source inspection used the documented fallback. Local verification passes `1198` tests plus `54` subtests, focused 66-test verification, compilation, and diff checks. | Review and merge PR #335 with all six checks, require fresh exact-main CI/audit/native Windows, then dispatch one new protected run for that exact SHA. Require the automatic browser evidence and complete cleanup before any artifact gains installation authority. |
| 2026-08-12 | Protected exact-artifact automatic browser qualification | Implemented locally; no protected artifact or workstation mutation | PR #333 review identified that the protected workflow's existing regional-denial, incomplete-response, and pending-navigation scenarios all depend on an unpacked extension, so they cannot prove the production extensionless worker included in the exact app. The protected harness now composes its closed HTTPS fixture before install, patches only the installed disposable LaunchDaemon's frozen browser override environment, restarts that exact daemon, and runs the existing full `original -> worker -> original` navigation assertion before continuing the semantic-extension matrix. The assertion requires complete CSS, JavaScript, image, and ready callbacks, extensions disabled, no manual reload, and exact worker/profile cleanup. Account-backed owned Geph remains live and is rechecked after restart; normal uninstall and final workflow checks still require all product/user state absent and external PF state unchanged. The workflow pins the same complete LaunchServices-valid Chrome for Testing `151.0.7922.77` as ordinary packaged CI. Production code, routing policy, browser idle behavior, and external DNS/proxy/PAC/VPN/PF owners are unchanged. Local verification passes `1197` tests plus `54` subtests. | Review and merge only with all six checks, pass fresh exact-main CI/audit/native Windows, then dispatch one protected run for that exact main SHA and inspect the automatic-path plus cleanup evidence. Do not install any existing or branch artifact. |
| 2026-08-12 | Packaged pending-navigation result raced Chrome cleanup and worker-relay recursion | Qualified on exact main in PR #332 | Documentation-only head `79abf93cfa61a448ed7681567f8f3c226b781cd1` left product code unchanged but packaged job `94021442646` failed after roots `original -> worker`: the worker logged `browser_worker_failed:submit_rejected`, then the daemon retried stale secondary jobs as `claimed_job_invalid`. The previous exact code had passed packaged job `94019999739`, making this a real intermittent timing boundary. Moving submission before cleanup was necessary but packaged job `94032209506` reproduced the same rejection, proving that a rejected result could still lose its guard too early. An accepted result now keeps its exact-host guard until the one-shot launcher positively confirms exact worker and Chrome/profile cleanup, including cleanup beyond the original capability expiry. Each launcher-generated random 64-bit ID crosses only the owner-only local claim/submit IPC and binds guards to the exact capability/launch pair. Launcher bootstrap/start/wait/disappearance/PID/identity failures, worker-reported Chrome/profile cleanup failure, and an unknown/crashed exit retain that pair even after successful `bootout`, while a later confirmed launch can release only its own pairs; qualification logs never print the ID. The immediately preceding release's otherwise exact stale plist remains cleanable only in its precise legacy environment shape without the new key. The broker reports the exact claim before delivery, so expiry, rejection, revocation, or relay teardown of that active claimed capability promotes its host to the same cleanup-bound guard; unclaimed equivalents remain bounded to original expiry. Rejection logging is limited to a static class. A rejected enqueue is removed with no guard. After a false notification, queue discard and the no-worker proof share the lifecycle lock, so a claimed or restarting worker prevents discard; an ambiguous notification exception remains guarded. Capabilities and guards share one 32-entry admission bound; a new job is rejected at capacity rather than evicting live authority or an unexpired guard. Head `349e00e` passed all six PR checks including packaged job `94034409872`. Cleanup-bound head `1a53d37` then removed the original failure but packaged job `94038042816` recorded only `original`, with a primary `ci_origin_invalid`, one start timeout, and three expired-lease `claimed_job_invalid` retries. The closed CI origin had received an unrelated background-host job from the runner-wide transparent path. Under the exact three disposable markers, capability admission now requires the same exact host, public IP, and port-443 tuple already authorized for fixture loopback mapping; malformed configuration fails closed and production remains unchanged. Head `3a87c02` passed all six checks, and packaged jobs `94042532588` plus explicit repetition `94044217785` each passed the original-to-worker-to-original lifecycle and exact cleanup. Cleanup-confirmation head `0512a0bb` also passed all six checks including packaged job `94047866907`; exact-launch head `2d977cf6` passed all six checks including packaged job `94053777620`. Fresh review proved that allowed worker execution can cross capability TTL, that neither successful LaunchAgent cleanup nor later-launch cleanup proves earlier worker/browser teardown, that worker-owned Chrome cleanup must also be proven, and that upgrades must retain exact legacy stale-worker cleanup. Final reviewed head `0d30a371` passed all six PR checks; packaged jobs `94058618509` and `94060386147` independently proved the complete lifecycle. It merged as `b5514a693cfa412650d54878c0ccee8d8b664a07`; exact-main CI `31580485874`, audit `31580485872`, and native Windows run `31580485841` passed. Exact-main packaged job `94062155231` again proved `original -> worker -> original`, styled readiness, exact cleanup/uninstall, preserved sentinels, and unchanged global PF. | Keep the exact-main gates required. Before any protected run or workstation transaction, add the extensionless automatic worker path to the protected exact-artifact gate; its current unpacked-extension scenarios cannot supply that proof. Do not install an existing, branch, or merely protected artifact. |
| 2026-08-12 | Composed local pending-navigation recovery | PR #329 implementation head passed all six required checks; release gates still open | The daemon composes the closed broker, one-shot capability, lazy Aqua worker, and exact stale cleanup without adding an idle browser or browser extension. Pinned Chromium job `93979264186` independently proved extension-free retry: after the first top-level request remained pending and closed without a response, Chrome made exactly one second root request and loaded one CSS, JavaScript, image, and ready callback in 11,068 ms. Packaged job `93979264195` passed the hidden sandboxed worker in 13,170 ms and the later install/uninstall lifecycle. Deterministic traffic coverage proves that only the exact relay-bound result advances the local stage. Codebase graph discovery was retried first and again returned `Transport closed`, so inspection stayed limited to the existing relay, IPC, launcher, and lifecycle seams. | Require the docs-only successor checks and merge only the exact green head. Treat installed update, active-worker uninstall, idle cost, and complete composed original-navigation qualification as unresolved. |
| 2026-08-12 | Automatic local browser-signal delivery on unmanaged macOS | Official Chrome surfaces reviewed; no supported silent self-hosted extension install exists for ordinary unmanaged branded Chrome | Chrome's external-extension preference file on macOS must point to the Chrome Web Store and still presents an enable confirmation. A self-hosted extension may be force-installed silently only when Chrome is managed through MDM, MCX/domain membership, or Chrome Enterprise Core. Treating a personal installation as enterprise-managed would add external enrollment or machine policy ownership and is not the local zero-setup product path. Unified Headless Chrome can run extensions and is suitable for a bounded local worker experiment, but a separate synthetic navigation is not route authority unless it safely correlates to and completes the original user-visible navigation. Crawlee and `microlinkhq/browserless` are crawler/Puppeteer orchestration layers, while CloakBrowser and `puppeteer-real-browser` target anti-bot behavior; none supplies ownership of an existing user tab. | Add a headless Chrome for Testing qualification mode to the existing frozen-origin companion harness. Prove extension/native messaging and measure launch/RSS first, then add a closed original-navigation correlation fixture before considering runtime composition. |
| 2026-08-11 | Exact eight-second pending-navigation fixture crossed a floating-point cancellation boundary | Exact-main `checks` failed; the same source passed local, PR, and previous exact-main runs; runner value reproduces locally | Docs-only main `2635f59f742b63a553f0df20f57e79f625b9a2f9` passed audit `31523112491` and Windows `31523112520`, but CI `31523112515` computed `(last_downstream_at + 8.0) - last_downstream_at` as `7.999999999999986` in `test_unknown_handshake_only_idle_waits_for_browser_pending_signal`, so the production `>= 8.0` guard correctly rejected the nominal boundary. This is fixture arithmetic, not routing evidence. Keep `UNKNOWN_PRE_RESPONSE_IDLE = 8.0` and bracket the contract at one millisecond before and after the threshold. | Land the test-only correction, require its PR checks and fresh exact-main CI/audit/Windows evidence, then resume the Chrome Web Store distribution gate. |
| 2026-08-11 | Protected unpacked Chromium success did not transfer to a clean branded-Chrome profile | Exact protected artifact passed; controlled workstation transaction rolled back on the first browser smoke | Main `8fe21229994e0ddc643762d0ece2203bc79313cc` passed CI `31509795963`, audit `31511314605`, Windows `31509795798`, and protected owned-Geph run `31511415912`. Its artifact `9110154812` passed semantic v1/v2/v3, styled-resource, owned-Geph lifecycle, signature, manifest, and ZIP-integrity checks. Transaction `271C43D9-4906-4AF3-88E8-C2EF146A33ED` reached coherent active daemon state, but a fresh isolated headed branded Chrome kept `xpersonatoy.com` pending for 75 seconds and exact rollback restored all binary hashes and network/runtime invariants. The registered native-host manifest was present, yet the clean profile had no unpublished companion; the root log consequently contained no semantic or recovery event. The protected gate loads the source as an unpacked extension, so it proves the product path but not production distribution. This does not justify changing routing, byte-only authority, or the evidence ladder. | Land a deterministic store ZIP/provenance gate plus privacy/listing disclosures. Then require publisher review and a clean branded-Chrome profile with the exact published/enabled extension ID before another exact-main workstation transaction. |
| 2026-08-11 | Browser target remains pending as `about:blank` after valid TLS records | Workstation symptom reproduced; PR #313 review rejected byte-only closure and the branch now requires a browser-owned pending-navigation signal | Main `58a67d0262fc8331dae05e615aaa61ce032a41a6` passed CI `31431925679`, audit `31431925668`, Windows qualification `31431925670`, and protected run `31432845423`. Exact artifact `9079910704` passed the broad local/geo browser matrix in transactions `257E1EB0-1DED-4F17-8963-22550D568B9B` and `D64565C3-A494-4C82-8C15-ABB69275C259`, but fresh headed Chrome kept `xpersonatoy.com` pending for 75 seconds with and without QUIC. Copying the visible `about:blank` address yielded the target URL, proving an uncommitted navigation rather than a wrong destination. Direct Chrome used IPv4 `23.227.38.70:443`; owned Geph loaded the origin, and curl's Cloudflare challenge was not representative. Review correctly identified that a quiet WebSocket can share the same byte shape, so relay silence cannot be closure authority. Frozen semantic signal v3 now reports only a still-loading same-host top-level `pendingUrl` after eight seconds. The daemon correlates its privacy-bounded hostname/request start to one eligible live relay, advances only one incomplete local stage, and leaves the final relay open whenever independent confirmation is not actually scheduled or does not succeed. No hostname rule was added. Full verification passes Python/script `1105` plus `41` subtests, Chromium `24`, Safari `7`, Rust tray `84`, core `35`, Windows `241`, and userspace evaluation `40`/`40`, with all Clippy and continuity checks clean. | Update PR #313, resolve both review threads, and merge only when green. Then require exact-main gates and one fresh protected qualification; install only its artifact and place the real browser case early in a controlled smoke with exact rollback on first failure. |
| 2026-08-10 | Proven owned-Geph handoff arrived after the client TLS deadline | Exact workstation timing defect reproduced; bounded successor passes `1092` tests plus `41` subtests and every cross-language check | Main `38e601e7f52a21805a15b18d62147685431adc1f` passed CI `31423659071`, audit `31423659346`, Windows qualification `31423659158`, and protected run `31424182604`. Exact artifact `9076656013` reached active StatusV2 in transaction `C7208EA1-0999-4BD7-B6AC-3AEFFBDC5133`; broad local and geo smokes passed, but four Modrinth attempts ended before TLS payload and triggered exact rollback with DNS `111.88.96.50/51` and every external owner preserved. The private log showed the one-shot owned-Geph route finally receiving payload at approximately the original client's 15-second deadline. Post-rollback controls proved direct timeout, owned SOCKS HTTP `200` in about 1.3 seconds, and a complete production MemoryBIO TLS exchange through the same listener. The fix retains one 30-second exact-host request-only successor only after owned payload plus downstream/client close, binds the consumed claim to that normalized host, and tries it before the local ladder. It cannot chain, learn, persist, or affect protected/static routes or external state. No hostname rule was added. | Merge only with green PR checks, then require exact-main gates and one fresh protected qualification before another controlled install. Put Modrinth early in that smoke and roll back on first failure. |
| 2026-08-10 | Final unknown-host authorization races found by PR review | Fixed locally; `1087` tests plus `41` subtests pass | Five stale-authority windows remained after the initial Modrinth correction: browser eligibility preceded token reservation, a candidate-backed request could lose its already-spent request right while waiting for owned-Geph recovery, direct semantic/transport precursor workers were absent from noise invalidation, a new precursor could revive an old token, and one worker's cleanup could revive an overlapping precursor. Eligibility plus reservation now share the noise lock; a spent proof remains request-only through the bounded wait; both precursor registries are revoked; and the host marker remains until every precursor and confirmation-token owner has exited. No hostname rule or network-setting mutation was added. | Finish current-head review, then require exact-main CI/audit/Windows and one fresh protected qualification before installation. |
| 2026-08-10 | Complete Modrinth route proof was suppressed by unrelated unknown-host noise | Exact workstation defect reproduced; one-shot correction and deferred-learning hardening under review | Main `4dca2cb602c509ef081a10b85f59ef0b0996a314` passed CI `31400498678`, audit `31400495433`, Windows qualification `31400495510`, and protected owned-Geph run `31401394701`. Exact artifact `9067906813` reached active StatusV2 in transaction `A4FBBC17-F27F-4327-8171-A89E22C27B0C`; Steam, Google, Spotify, Discord updater/gateway, YouTube HTML, real headed-Chromium Googlevideo playback, CrystalIDEA, and ChatGPT transport returned payload. Four Modrinth attempts then ended before TLS payload, so immediate exact rollback restored the previous app, removed the root daemon/listener/private PF/runtime state, and preserved DNS `111.88.96.50/51`, proxy/PAC, default route, Telegram, and the pre-existing owned Geph PID. Post-rollback A/B proved direct Modrinth still timed out while the unchanged owned `:9954` listener returned a complete HTTP `200`. A no-PF production-stage probe independently reproduced system, app-owned DNS, and multiple local-strategy zero-payload closes. Code tracing then found that `note_zero_payload_route_failure()` retained the exact observations but refused to create a candidate whenever five arbitrary unknown hosts were noisy; `_try_unknown_owned_geph_route()` accepted only that candidate, so it never tested the known-live owned backend and emitted no Modrinth event. The correction preserves the global guard for confirmation and persistence but spends a complete exact zero-payload proof on one current replay-safe request. Authorization and stale candidate are marked spent before the first await; the observations remain until normal expiry so the global guard stays active, and every stage must be observed again before another one-shot. First payload remains mandatory and no learning worker is scheduled. Review found that an older post-drain marker could otherwise wait for noise expiry and revive persistent learning. The hardened reducer now discards all candidates and deferred markers and invalidates active confirmation authority as soon as network-wide noise is observed; only a fresh post-noise proof can restore learning authority. Follow-up race review proved that a quiet candidate also has to spend its exact proof before its first await and that regional-denial/incomplete-response workers must consult revoked authority inside their final persistence lock. Both paths now do so, preventing mid-dial noise from authorizing a second request or an already-running semantic worker from learning after the transition. Production noise writers now use the same lock as learned-route commits, removing the remaining final-check interleaving. No hostname rule was added. | Repeat the focused and full local checks, then complete PR review. After merge, require exact-main CI/audit/Windows and exactly one fresh protected qualification; install only that artifact and repeat the controlled browser plus unknown-host smoke with immediate rollback on first failure. |
| 2026-08-10 | Owned Geph accepted SOCKS while a reviewed target stream stalled | Exact runtime handoff defect reproduced; generic same-request fallback passes focused and daemon tests | Main `99da0eded9eaf0a0d629c9bd48f758b013f6d051` passed exact-main CI/audit/Windows and protected run `31389915668`. Artifact `9063320265` reached active StatusV2 in transaction `8EAF7313-02F9-44EE-90C6-F08F341A6E89`; Google, Spotify, Discord, YouTube, and Googlevideo passed, but Steam Store timed out during TLS setup. Exact rollback restored the prior app and preserved DNS `111.88.96.50/51` plus external state. Direct post-rollback Steam returned HTTP `200`, 1,061,394 bytes, in about one second. Code tracing proved that runtime Geph readiness ended at local SOCKS `CONNECT` plus ClientHello send, then committed to an unbounded relay without a target byte. The correction keeps the first flight replay-safe until one target byte arrives under a four-second absolute deadline; pre-payload timeout/EOF/reset closes only that stream, records the Geph failure before any successful fallback return, and continues through the frozen original destination. No hostname rule was added. | Complete full local and PR checks, exact-main gates, and exactly one fresh protected qualification. Install only that newly qualified artifact and require Steam early in the controlled smoke; roll back on the first failure. |
| 2026-08-10 | Owned-Geph replacement exposed SOCKS before its tunnel carried payload | Exact workstation race identified; generic readiness correction passes focused and full Python tests | Main `b9b989680abe4519a8ba2656697d83f175693a89` passed exact-main CI/audit/Windows and protected run `31380099738`; artifact `9059610687` reached active StatusV2 in transaction `7D29A3E8-1B4C-4E51-A2D8-8A2E6A5164C7`, but four incomplete-response smokes remained unlearned and ended `rejected`. The root log records two owned replacements followed immediately by backend-unavailable semantic probes. The user-owned Geph log contains no target tunnel in that window and shows authentication/session establishment completing only after listener startup. Code tracing confirmed that `execute_owned_geph_restart()` returned after exact PID, ownership, listener, and control liveness, and `_retry_semantic_geph_probe_after_owned_restart()` immediately called the target probe. The correction pins the successor and requires a bounded existing-portfolio HTTPS payload canary through the same PID before the target probe; no target rule or weaker proof was added. Exact rollback removed the root interception path and preserved DNS `111.88.96.50/51` plus external state. | Complete all language, browser, continuity, and diff checks; merge a small PR only when green. Then run exact-main gates and exactly one fresh protected qualification before another controlled install. |
| 2026-08-10 | Partial TLS watchdog never reached content confirmation; valid partial HTTP/2 DATA was rejected | Exact workstation failure reproduced; generic correction and review hardening pass focused tests | Qualified main `00c48edad207dfa53442b9b6b713b02908bdeb7e` and artifact `9045740737` reached active StatusV2 in transaction `82D444BE-2F5C-4E7F-85EE-01220B50474F`, but the first required `xpersonatoy.com` smoke twice returned HTTP/2 `200`, `15,041` bytes, and curl error `18` after about 6.6 seconds with no recovery event; exact rollback completed without changing user DNS or external state. Code tracing found that the six-second partial-record watchdog cancelled the relay before the fifteen-second content observer. It now preserves the exact public-IP candidate, but review confirmed that route-authorizing content confirmation must still wait for independent system, app-owned DNS, and two local-strategy failures. A read-only exact-address control exposed a second false negative: after valid HTTP/2 headers and 16,384 body bytes, the peer began a valid 8,192-byte DATA frame on stream 1 but delivered only 1,386 payload bytes before the deadline; the parser classified every partial frame as a protocol error. The correction recognizes only a fully validated unfinished DATA frame on the active response stream after prior body bytes. Review hardening accepts a complete nine-byte nonempty unpadded DATA header and rejects any partial frame whose declared data would exceed `Content-Length`. It does not learn from TLS bytes. Live controls report direct incomplete after 25 seconds and a complete `1,113,091`-byte identity response through the unchanged verified owned-Geph listener in about nine seconds. | Repeat the full local suite and PR gates after review hardening. Then require exact-main gates and one fresh protected qualification before another controlled install; install only that run's artifact and roll back on the first failed smoke. |
| 2026-08-09 | HTTP/2 partial-body confirmation disagreed with its HTTP/1.1 control | Root cause reproduced without PF mutation; protocol-aware correction implemented locally | Exact main `a38c6d12fe2ddc84059c7b77fd7bc97902d0b151` passed CI `30862641149`, audit `30862641178`, Windows qualification `30862641141`, and protected owned-Geph run `31326467025`. Its exact artifact reached active StatusV2 in controlled transaction `C17E2DFE-CC33-4FBE-8C61-8F76418D98C5` and passed Google, Spotify, Discord, YouTube plus a real Googlevideo fragment, Steam, CrystalIDEA, ChatGPT, and Modrinth. Four `xpersonatoy.com` HTTP/2 responses then returned `200` but ended with curl error `18` after 55-70 KiB, so exact rollback removed the daemon/PF/runtime state and preserved DNS `111.88.96.50/51`, both Geph owners, proxy/PAC, and default route. Code tracing showed that the client observation was HTTP/2 while the independent completion probe advertised no ALPN and sent HTTP/1.1, so a complete HTTP/1.1 response rejected the real HTTP/2 evidence. A no-PF live control with the new probe proved direct HTTP/2 incomplete. The owned-Geph HTTP/2 control then exposed two independent local false negatives: the origin ignored `Range` and completed at 1,045,719 bytes, above the old 512-KiB cap, and a six-second deadline stopped after 470,846 bytes. With the existing two-MiB semantic cap and a background-only 20-second deadline, the same owned listener completed all 1,045,719 bytes. No hostname rule was added. Automated review then found that a parser error after payload, a compressed partial response, an immediately handled graceful GOAWAY, GOAWAY interleaved inside an open header block, a new `PUSH_PROMISE` after graceful GOAWAY, an increasing repeated GOAWAY boundary, or an unfinished body exactly at the byte cap could falsely look incomplete. Protocol errors, compressed responses, capped responses, rejecting GOAWAY frames, illegal header-block interleaving, increasing GOAWAY boundaries, and post-GOAWAY new push streams now remain unknown. `GOAWAY(NO_ERROR)` permits only already eligible streams to finish outside a header block, and later GOAWAY frames may only retain or lower its `last_stream_id`. An exact-cap response remains valid only with `END_STREAM`, and a protocol or acknowledgement-write error recorded alongside completion keeps owned-Geph evidence unknown. Full local verification passes with `1047` Python tests plus `41` subtests, `255` script, `21` Chromium companion, `83` Rust tray, and `32` Rust core tests. A clean Python 3.13 PyInstaller build also runs its frozen daemon-free `--status` path with the new helper included. | Repeat PR review and merge only with green PR CI/audit. Then require exact-main gates and one fresh protected qualification before another controlled install. Include Weather regional-denial semantic smoke after the transport case passes. |
| 2026-08-09 | Weather root redirect differs from final regional-denial page | Read-only control confirms the existing semantic split | `www.weather.com` directly returned the generic regional-denial page, while the same host through owned Geph returned a complete bodyless `301` to `https://weather.com/`; the canonical `weather.com` origin then returned payload through the same owned listener. A bodyless redirect is valid HTTP completion but cannot satisfy the nonzero-payload route proof by itself. The existing Chromium companion follows the real browser navigation and remains responsible for final rendered denial plus one bounded reload. No hostname rule or transport relaxation is justified. | Preserve redirect and canonical-host separation in the controlled Weather smoke; do not treat a zero-byte redirect as a usable payload. |
| 2026-08-03 | Live Weather regional-denial control | Exact production helper detects the observed direct response | A read-only exact-IP HTTP/1.1 control on the workstation returned a complete `403`, `Content-Length: 48`, and `This content is no longer available in your area`. The first implementation incorrectly returned false because the shared route-usability helper intentionally rejects all `4xx`. HTTP framing completion is now a separate invariant from response usability: ordinary route qualification still rejects `4xx`, while the semantic canary may inspect a completely framed `2xx`-`4xx` response except `429`. The same production helper then returned `regional_denial=True` for the live response. No Slipstream process, PF, DNS, proxy/PAC/VPN, or Geph state was changed by this control. | Preserve both the synthetic `403` framing regression and the protected generic Chromium scenario; never weaken ordinary successful-response qualification. |
| 2026-08-03 | Browser-independent complete regional-denial canary | Implemented locally; broad daemon/traffic regressions pass | A rendered denial is invisible inside the intercepted TLS stream, but a second independent request can safely inspect the service root without decrypting browser traffic. For the first eligible unknown `system/plain` path, the daemon probes the exact observed public IP with normal hostname certificate validation, no cookies/path/query, identity encoding, a `128 KiB` cap, two-worker limit, eight-host-per-minute budget, and ten-minute exact-host cooldown. A complete body containing a strong generic regional-denial phrase can only schedule the existing owned-Geph semantic proof; it cannot learn a route by itself. Normal, compressed, incomplete, `429 local_rate_limited`, static/protected, and unowned-backend cases stop. This catches the observed Weather-style root denial without naming the service. It cannot diagnose a denial that exists only on another path or after JavaScript execution, and it cannot reload the already rendered page. | Complete the full suite and review, merge only with green PR CI/audit, then run exact-main and one protected account-backed qualification. Keep Chromium/Safari distribution as the complementary path-specific and reload mechanism. |
| 2026-08-03 | Partial HTTP/2 body and rendered regional denial are two generic failure classes, not site rules | Exact artifact rolled back; bounded transport trigger implemented; production companion delivery remains open | Exact main `40fac7693e229de34adb6988fdf7cd08b28d1cbf` passed CI `30845033722`, audit `30845035284`, native Windows `30845034732`, and protected run `30846312090`; artifact `8868928993` passed broad workstation smoke before four HTTP 200 / curl 18 partial-body responses forced exact rollback in transaction `8E4BA969-2C1D-4B89-B9FA-71478789FF9E`. No daemon event existed because the client closed first after complete TLS records and relay teardown cancelled the idle observer. The generic correction requires two bounded unknown `system/plain` observations and then only schedules the independent local HTTP completion probe; ciphertext cannot advance routing. Separately, the exact observed `weather.com` message already passes the host-agnostic `regional_access_denied` browser detector and protected semantic fixture. Transport cannot read rendered meaning. | Pass full checks and merge the small transport PR only when green; requalify exact main before installation. In a separate delivery PR, finish all code-side Chromium/Safari packaging and lifecycle work while keeping store review, signing, and user browser enablement as explicit external gates. |
| 2026-08-03 | Googlevideo still received runtime TLS EOF after the protected short-close correction | Exact artifact rolled back; bounded medium-close correction passes locally | PR #303 is exact main `c0cdeafc3b774facbb04986605c885fc1016bc37`; CI `30837945703`, audit `30837946899`, native Windows `30837945170`, and protected run `30838499747` passed. Artifact `8865902703` reached active StatusV2 in transaction `B06FF48A-C140-4E53-B052-DBEB9CE780BA`; Google, Spotify, Discord, and YouTube HTML returned payload, but a real format-18 Googlevideo download ended all ten retries with `UNEXPECTED_EOF_WHILE_READING`. Exact rollback completed and preserved DNS `111.88.96.50/51` and every external owner. The private log contained no detector event. PR #303 bounded orderly protected closes below `32 KiB`, while generic unknown-host code already recognizes framed closes through `512 KiB`. The real byte class was not measured, so this diagnosis remains an evidence-consistent inference; a roughly `96 KiB` Googlevideo traffic contract reproduces the gap. The correction keeps short and medium evidence separate, requires two matching exact host/strategy medium closes, advances an already active local fallback after one matching close, and remains YouTube-only, local-only, and Geph-ineligible. | Review and merge the small PR only when green. Then require exact-main CI/audit/native, exactly one fresh protected qualification, and another controlled real-media transaction using only that run's artifact. Do not reinstall artifact `8865902703`. |
| 2026-08-03 | Real Googlevideo media retries received TLS EOF after YouTube HTML succeeded | Exact artifact rolled back; generic protected-local correction is locally verified | PR #302 is exact main `00fb7367b2f7262bfd8fa25a2060c3ba487b11ee`; CI `30828097393`, audit `30828098120`, native Windows `30828097061`, and protected run `30828740943` passed. Transaction `D104F3FA-0B0C-4387-919A-AF6666E097DB` reached active StatusV2 and passed Google, Spotify, Discord, and YouTube HTML, but a real format-18 Googlevideo download produced ten `UNEXPECTED_EOF_WHILE_READING` retries. Exact rollback preserved DNS `111.88.96.50/51`, owned Geph, and external state. The root routing-log delta contained no event. Code tracing proved that initial payload was marked successful before relay completion; server-first close handling required an unknown-route stage, while Googlevideo is protected YouTube `direct_first`. The correction tracks TLS framing for every protected local route. One reset/incomplete record or two exact host/strategy short closes demotes only the local strategy and schedules exact-host re-sweep. `direct_first/plain` is skipped for one minute so the next request reaches ranked local desync. No hostname rule or Geph action exists. Local verification passes with `981` Python tests plus `41` subtests, `83` Rust tray tests, and `21` Chromium companion tests. | Review and merge a small PR only when green. After merge, require exact-main gates and exactly one fresh protected run; install only its artifact and repeat the real Googlevideo smoke with immediate rollback on first failure. |
| 2026-08-03 | Payload arrives through complete TLS records and then the direct stream remains open without progress | Exact artifact rolled back; generic non-destructive observer implemented locally | PR #301 merged as exact main `6da4c85c5e19422029eb8cca67fabfb87d26ef4c`; CI `30818005077`, audit `30818006222`, native Windows `30818005042`, and the sole protected run `30818758283` passed. Artifact `8857990162` has GitHub digest `sha256:d5aa7517a6c0faefc215ef666978e0eae7accd5ca4e3e704a3f942094b60e6e7`. Its controlled Mac transaction preserved DNS `111.88.96.50/51` and every external owner; the broad smoke matrix passed, but four `xpersonatoy.com` attempts still returned HTTP 200 and 53-59 KiB before timing out, with no detector event, so exact rollback completed. A direct HTTP/1.1 control then returned HTTP 200 and 20,120 bytes before a 45-second timeout. This is not limited to an HTTP/2 browser error or an incomplete TLS record: the transparent relay lacks an event while a sequence of complete encrypted records simply stops progressing. The correction adds one idle observer to eligible generic local streams. It never ends or reroutes the active stream. Each idle is accepted only after valid TLS framing yields at least one complete record, and records only its actual system, app-owned DNS, or named local-strategy stage. System plus app-owned DNS plus multiple distinct local-strategy observations remain mandatory. Every network-wide guard evaluation prunes expired partial, zero-payload, payload-idle, and server-first evidence before counting hosts. Only the complete ladder may schedule the existing original-system-public-IP, certificate-validating HTTP completion probe; that worker learns nothing unless direct framing is provably incomplete and verified owned Geph independently returns a complete usable response. Probes are exact-host cooled and globally capped at four. Static policy, Discord, YouTube, Googlevideo, external Geph, and external network state remain excluded. | The latest two review findings are fixed and full local verification is `975 passed, 41 subtests passed`. Repeat automated review and PR CI, then merge only when green. After merge, require exact-main CI/audit/native and exactly one fresh protected qualification; use only that run's artifact for another controlled transaction. |
| 2026-08-03 | Share Slipstream bypass with devices connected to a phone or desktop hotspot | Feasibility recorded; no runtime implementation | Android [`VpnService`](https://developer.android.com/develop/connectivity/vpn) owns one user/profile VPN interface, while [`TetheringManager`](https://developer.android.com/reference/android/net/TetheringManager) control starts at API 36 and may reject apps without change permission. AOSP documents that [tethering offload](https://source.android.com/docs/core/data/tethering-offload) can forward between modem and peripheral without the app processor, so ordinary device-VPN success is not evidence that hotspot clients use it. Apple documents [VPN route control](https://developer.apple.com/documentation/networkextension/routing-your-vpn-network-traffic) for device traffic and [`NEHotspotConfigurationManager`](https://developer.apple.com/documentation/networkextension/nehotspotconfigurationmanager) for joining/configuring Wi-Fi, not an ordinary-app Personal Hotspot forwarding API. Universal transparent sharing is therefore not promised. The first portable candidate is an authenticated app-owned HTTP/SOCKS relay explicitly configured by the client; a native transparent adapter is allowed only after a per-platform physical-device proof. | Keep in the M4 deferred backlog. Prototype on disposable Android first, then iOS feasibility; require a second-device payload, policy preservation, bounded clients, and exact cleanup without root or external-network mutation. |
| 2026-08-03 | Repeated short server-first closes required at least eight client-visible failures before content confirmation | Exact qualified artifact rolled back; generic convergence correction locally green | Exact main `50fa7a07074f5645afb105943b3a80a1435a38a9` passed CI `30811692452`, audit `30811692302`, native Windows `30811692540`, and the sole protected run `30812213963`; artifact `8855325326` matched inner ZIP SHA-256 `ad0bad2cf354be60bdbcbb7836556f7350ce3b1290f6262b466f4b6fc544e5f5`. Transaction `D4B90B18-B73F-418D-AC83-92DA48C4CFE9` preserved DNS `111.88.96.50/51` and all external state while the broad smoke matrix passed, but four `xpersonatoy.com` responses ended with curl error `18`; exact rollback completed and the root-log delta contained no detector event for those attempts. The frozen regression required two matching closes on system, Xbox DNS, and two local strategies before the content-aware probe: at least eight failures. The correction schedules the existing exact public-IP, certificate-validating HTTP completion probe after the second matching system/plain close. One close remains inert, Xbox DNS remains the next local fallback, the existing network-wide failure guard remains mandatory, and encrypted bytes remain non-authorizing. Only proven local incomplete framing plus complete owned-Geph evidence may learn the exact host. No hostname rule or system-network mutation is added. | Merge only after full local and PR gates. Then require exact-main CI/audit/native and exactly one fresh protected qualification; install only that run's exact artifact with immediate rollback on the first failed smoke. |
| 2026-08-03 | Mutating owned-Geph `kickstart` outlived the shared command timeout | Exact artifact rolled back; full local verification green | Exact main `3d40ce7dbc9c89cdef39f03499062998b3856687` passed CI `30803833248`, audit `30803833308`, native Windows `30803833447`, and the sole protected run `30804356739`; artifact `8852219623` matched inner ZIP SHA-256 `9cdfd2b2b46189bf19b7490006a26ecc9d06e641c79e274a88e0519295b72eb0`. After one operator-threshold false rollback, transaction `38599211-5C24-42B3-953E-D90DD605CB79` preserved DNS `111.88.96.50/51` and all external state while Google, Spotify, Discord, YouTube/Googlevideo, Steam, CrystalIDEA, ChatGPT, and Modrinth returned payload. Repeated `xpersonatoy.com` responses ended with curl error `18` after 53-59 KiB. Root logs show the generic detector learned Modrinth, one owned replacement completed, and the next exact `launchctl kickstart -k` was reported unavailable after the shared five-second timeout. The verified LaunchAgent nevertheless replaced its listener PID later. Main treated `returncode=124` as a definitive no-op and released recovery state before the delayed mutation converged. The correction gives the mutating command completed/rejected/indeterminate outcomes, keeps the existing drain through a bounded exact-successor observer, accepts only a changed fully owned live PID, rejects unknown/external listeners, and never repeats one unresolved indeterminate command. It adds no site rule and changes no routing or system-network policy. | Merge only with green PR CI/audit, then require exact-main CI/audit/native and one fresh protected qualification. Use only that run's exact artifact for the next controlled install. |
| 2026-08-03 | Medium and large framed responses escaped browser-independent incomplete-response recovery | Exact qualified artifact rolled back; generic bounded correction locally green | Exact main `f8fb0c099c41f7e3bbd810042c8990a49febd665` passed CI `30763846949`, audit `30763846945`, Windows qualification `30763846998`, and protected owned-Geph run `30764174229`. Artifact `8838433677` matched inner ZIP SHA-256 `4e46c2c367c67335c60310ce69eeee07be8a628ec3c248559c2e5e62dd9e2c97`. The first one-off installer check raced the intentional dormant-to-active transition; corrected transaction `C3CDCD9F-F3A1-4733-9164-3C0A4A3FF5CB` waited for coherent active StatusV2 and installed successfully without changing DNS `111.88.96.50/51`, proxy/PAC, default route, global PF, owned Geph, or Telegram. Google, Spotify, Discord, YouTube, Steam, CrystalIDEA, and the ChatGPT HTTP path returned payload. Modrinth and `xpersonatoy.com` returned HTTP 200 but ended with curl error 18 after 55-116 KiB, so exact rollback restored the prior app and removed every root-owned runtime component. The production observer treated any orderly response above 32 KiB as complete and cleared evidence, although the existing exact HTTP probe could safely distinguish a complete body from a framed shortfall up to 512 KiB. The correction retains two bounded exact system/plain observations only as permission to run that content-aware probe; it does not advance the local ladder from encrypted byte count. Complete responses stop locally. Only proven incomplete local framing followed by complete owned-Geph evidence may learn the exact host. | Merge only after full local and PR gates. Then require exact-main CI/audit and one fresh protected qualification; install only its exact artifact with immediate rollback on the first failed payload smoke. |
| 2026-08-02 | Generic route was learned from opaque TLS bytes before owned-Geph session stability was proven | Controlled artifact rolled back; focused and full data-plane regressions pass locally | Transaction `5CCAE939-C2D8-4843-AF24-0E2D32C7C3D6` preserved all external state and passed the broad smoke matrix, but repeated `xpersonatoy.com` local partial responses were followed by a one-hour learned route whose next transparent request returned persistent HTTP `429 local_rate_limited`. The current same-request fallback cached the host after only the first encrypted server record, while its independent one-shot `HEAD` probe accepted any HTTP status. A one-shot final Geph attempt may still serve the current replay-safe request, but encrypted bytes cannot authorize future routing. Generic learning now requires two consecutive complete, usable HTTP responses on independent owned SOCKS sessions under one bounded deadline per probe; a failed second response may enter only the existing ownership-verified, two-replacement, globally cooled recovery. No hostname rule or external network mutation was added. | Pass the full suite and review, merge only with green PR CI/audit, require exact-main CI/audit and one fresh protected qualification, then use only that run's artifact for another controlled Mac transaction. |
| 2026-08-02 | Fifteen adjacent routing, DPI, relay, Telegram, QUIC, and platform projects | Code reviewed at pinned commits; no runtime dependency or workstation mutation added | Adopt four bounded contracts: clean-vantage diagnostics without route authority, MTProto protocol liveness with an authenticated continuation, typed local desync plans, and explicit replay-safety evidence. Reuse Android lifecycle and Windows transaction ideas for M4; keep QUIC, padding, multiplexing, and link-health ideas for M5. Reject mutable public-node feeds, global system mutation, public relay backends, and wrapper-driven system proxy control. GPL/AGPL implementations remain reference-only. | Convert only the four near-term contracts into separate small design/test PRs; do not add host rules or import endpoints from this audit. |
| 2026-08-01 | Protected outer Geph lifecycle rejected a valid coordinated replacement | Exact-main product/browser evidence passed; no artifact or install | PR #295 merged as `db5df67c11f72ce36e5e98513ab682a2fbb53174`; exact-main CI `30727142757`, audit `30727142778`, and Windows run `30727142747` passed. The sole protected run `30727352290` passed both complete Chromium semantic scenarios, then the outer account-backed lifecycle rejected `Geph ownership changed before a protected action`. Cleanup passed and artifact upload was skipped. The outer harness retained the initial PID across the semantic coordination window even though the daemon may legitimately replace its exact owned Geph backend there. The bounded fix accepts only a successor that passes the complete existing ownership/listener checks, requires the previous exact identity to disappear, and continues trayless and subsequent KeepAlive evidence from that successor. It does not relax product ownership, routing, PF, DNS, proxy/PAC/VPN, external-Geph, Discord, YouTube, or Googlevideo boundaries. | Pass focused/full checks, merge a small PR, require exact-main CI/audit, and dispatch one protected qualification for the resulting exact SHA. Install only its uploaded qualified artifact. |
| 2026-08-01 | Generic browser-independent incomplete-response evidence | PR #295 under review; automated review exposed and the branch now closes cross-class and single-reset evidence authorization, exact-stage reachability, and HTTP-syntax/coding ambiguity; no workstation mutation | Ordinary Chrome, Safari, and non-browser clients do not receive the unpublished semantic companion. The transparent relay cannot read encrypted HTTP framing, so repeated bounded server-first closes must independently complete the system route, app-owned Xbox DNS, and multiple-distinct-local-strategy evidence ladder; partial-record and zero-payload observations cannot fill missing stages. A single reset may advance only the older local recovery state and retains one exact same-stage retry inside the five-minute evidence window; the retry is claimed once and only a repeated matching failure enters this evidence class. Only then may a separate verifier connect to the original exact system-selected public IP with normal certificate validation and request identity-encoded `/`. It authorizes nothing unless strict HTTP/1 status with every required separator, header, strictly decimal `Content-Length`, content coding, transfer coding, and unpadded hexadecimal chunk syntax prove a 2xx/3xx framed body unfinished at EOF or the shared idle deadline; transfer coding is accepted only on HTTP/1.1. Complete, bodyless including `205`, connection-delimited, malformed, HTTP/1.0 transfer-coded, unsuccessful, compressed, unsupported transfer-coded, conflicting-framing, capped, non-public-IP, non-plain, static-policy, Discord, YouTube, and Googlevideo cases remain non-authorizing. Only after this local proof may the existing ownership-verified bounded Geph completion probe run; route learning still requires its complete usable response and remains exact-host and rate-limited. No hostname rule, PF/DNS/proxy/PAC/VPN mutation, external-Geph control, or current-request replay was added. | Repeat focused and full checks, resolve review threads with evidence, and merge only with green CI/audit. Then require exact-main CI/audit and one protected account-backed qualification; install only that run's exact artifact with prepared immediate rollback. |
| 2026-08-01 | Protected semantic recovery is not delivered to the user's normal browser path | Exact protected run passed; controlled workstation install rolled back | PR #293 is exact main `62aabd64d3f9dd0fd5f08401b198fc2ee35ae37d`; exact-main CI `30693565371`, audit `30693565390`, and Windows native run `30693565372` passed. The sole protected run `30711121048` passed all three account-backed owned-Geph payload phases, both Chromium semantic scenarios, cleanup, and network-state non-mutation. Artifact `8821938264` matched inner ZIP SHA-256 `e50bd77ca4fa94ea8077c5c105bc58ac34463945c50f3d0d29160f5b0f3a64d9`. Its controlled Mac install preserved DNS `111.88.96.50/51`, proxy/PAC, default route, global PF, owned Geph, and Telegram proxy. Discord updater/gateway, YouTube control plus real Googlevideo media, ChatGPT, CrystalIDEA, Modrinth, and Weather completed. `xpersonatoy.com` then returned HTTP 200 but curl error 18 after 16,401 bytes, forcing immediate exact rollback. Direct post-rollback traffic timed out after 50 seconds with 13,672 bytes, while the unchanged owned Geph session returned HTTP 429 with 18 bytes. The bounded two-replacement code is entered only after an authenticated incomplete-response semantic signal; curl cannot emit it, the Chromium extension is not published/installed in the ordinary profile, and Safari remains an unsigned runtime-unqualified preview. Thus CI qualified a real product mechanism but not its delivery to the user's everyday browser. No hostname rule is justified. | Add a generic production-reachable trigger or deliver the companion through a reviewed production path, preserving static-policy precedence, exact-host bounds, owned-Geph proof, and Discord/YouTube exclusion. Requalify before another primary-Mac install. |
| 2026-08-01 | A live owned-Geph exit can remain unusable after one exact replacement | Exact rollback complete; bounded two-replacement correction implemented locally | Exact main `3126f8404419403aee0eac0585a112c20b66cb78` passed protected run `30591636334`; artifact `8778619390` matched archive SHA-256 `3ca16e9303530a0ee288e1803196cd51bcb24146b399beea42a9cd5e674eb879` and inner ZIP SHA-256 `f705c9063108e4d08e070093a4a97f4e0a9d9c235f404b2a24f4a49ac914efaa`. Controlled transaction `C84FCEB4-DBB1-43C9-AA44-B0AF4243B6F7` reached fresh active StatusV2 and preserved DNS `111.88.96.50/51`, proxy/PAC, global PF, and external owners. Modrinth returned a complete 1,959,739-byte response; `xpersonatoy.com` then returned curl error 18 after 19,139 bytes, triggering immediate exact rollback. Post-rollback direct traffic remained partial. The verified owned `:9954` exit returned HTTP `429 local_rate_limited`; the first ownership-verified PID replacement remained `429`, while a second replacement returned a complete 1,058,817-byte HTTP `200` response. The previous one-replacement invariant was therefore false for this live exit state. The correction permits at most two sequential owned replacements under one drain and one global incident cooldown, revalidates ownership and changed PID before each probe, stops on first complete response, and otherwise fails closed. No hostname rule or external mutation was added. | Pass targeted and full local checks, PR CI/audit, exact-main CI/audit, then dispatch one protected qualification for the resulting exact main. Do not reinstall before that exact artifact passes. |
| 2026-07-30 | Live owned-Geph exit returns `local_rate_limited` after direct partial response | Exact rollback complete; generic bounded recovery implemented locally | Exact main `b29be61e554f5ad3ec71d2864e487fabbdb014cf` passed CI `30586625792`, audit `30586625648`, native Windows run `30586625811`, and the sole protected account-backed run `30587085951`. Artifact `8776982805` matched GitHub SHA-256 `83522d4cc9b7064f96d8a942858f869f8550034a676e49be43d176f41a409669` and inner ZIP SHA-256 `c9e5aa78169cc47c767e09b0148458d2141ea7da7c08326007dfec39d48c1439`. Controlled transaction `5B152F0D-7CC2-4160-80B6-10719A14FEB2` reached active StatusV2 and preserved DNS `111.88.96.50/51`, proxy/PAC, global PF, and external anchors. Modrinth returned 1,941,091 bytes; the next `xpersonatoy.com` smoke received a partial response and forced immediate exact rollback. Direct A/B then returned 20,169 bytes before stalling. Verified owned SOCKS `:9954` returned HTTP `429`, body `local_rate_limited`, and `Retry-After: 60`. Restarting only the exact owned `dev.slipstream.geph` LaunchAgent replaced its PID; the same request then returned HTTP `200` and 1,060,480 bytes. Listener/process readiness therefore did not prove exit-session payload usability. The generic correction acts only after an exact browser semantic failure plus failed complete owned-Geph HTTP probe, drains active owned sessions, verifies ownership and PID replacement, retries once, and learns only after a complete usable response. The existing ten-minute global restart cooldown bounds churn. No hostname rule or external mutation was added. | Pass full local, PR, exact-main, and one protected account-backed qualification for the new SHA. Use only that exact artifact for another controlled Mac transaction and retain immediate rollback on the first failure. |
| 2026-07-30 | Complete unknown-host proof still waited for the full local ladder | Exact qualified workstation artifact rolled back; convergence correction locally green | PR #290 merged as exact main `a4628c7301eee187c2dbc300b62adac05ff29846`; CI `30581889243`, audit `30581889244`, and the sole protected run `30582540761` passed. Artifact `8775261865` matched its GitHub and inner ZIP SHA-256 values. Controlled transaction `1FD68287-13D3-44EF-9E58-AF0B25617C80` installed exact daemon SHA-256 `4ad1f755a81d690d1f065d568a97eaad9da49fd26f040b243f83134219c88b5a`, reached active StatusV2 with owned Geph up, and preserved DNS `111.88.96.50/51`, proxy/PAC, global PF, and external anchors through installation. The first mandatory Modrinth request returned zero TLS bytes and hit the client's exact 15-second connect bound. Immediate rollback restored the previous app/runtime and owned Geph, removed every root-owned component and private runtime file, and left DNS and proxy/PAC byte-identical. The timeout correction was active, but production had six general strategies while the complete promotion proof requires only two distinct local strategy outcomes after system and Xbox DNS. `_handle_impl` ignored the `True` result from `note_zero_payload_route_failure()` and waited for the remaining four strategies before trying owned Geph. The previous regression mocked exactly two strategies and therefore hid the delay. The correction stops only the remaining unknown-host local probes once the complete replay-safe proof exists; every existing ownership, network-wide, real-payload, exact-host, protected-route, and external-state guard remains. No hostname rule was added. | Pass full local, PR, exact-main, and one protected account-backed qualification for the new SHA. Only that run's exact artifact may repeat the controlled Mac smoke; retain immediate exact rollback on the first failure. |
| 2026-07-30 | Generic unknown-host first-payload timeout | Exact qualified workstation artifact rolled back; generic correction implemented and locally green | Exact main `60811c1ddeccecb15687978f3bca62d15f4b882c` passed CI `30573765421`, audit `30573765030`, and protected run `30574330659`; artifact `8772158225` installed transactionally without changing DNS `111.88.96.50/51`, proxy/PAC, global PF, or external anchors. Discord gateway, YouTube control, and CrystalIDEA returned payload, while Modrinth timed out during TLS. Immediate rollback transaction `1111DA3F-CFD4-4601-A2A5-A26372E4449D` restored the previous app/runtime and proved root daemon, listener, private PF, token, and status absent. Code tracing found that direct and local first-payload timeouts were published as `pending`; `_handle_impl` therefore committed a silent stream and never reached the already-frozen same-request fallback. A bounded timeout after the complete TLS first flight and before any server byte is now explicit zero-payload evidence. It closes the owned attempt and may advance only after every required address/stage is complete; cancellations, connect failures, generic errors, and partial race evidence remain non-authorizing. No hostname rule was added. | Pass full local, PR, exact-main, and one protected account-backed qualification for the new SHA. Only that run's exact artifact may repeat the controlled Mac smoke; retain immediate exact rollback on the first failure. |
| 2026-07-30 | Protected Chromium top-frame correlation | Narrow browser observer and deterministic startup gate under review; no artifact or workstation mutation | Exact-main protected run `30561342773` passed packaged resources, the daemon-free boundary, account-backed owned-Geph initial/trayless/recovered Steam payload, unchanged system network state, and cleanup. The regional-denial browser scenario completed. The incomplete-response scenario received its first root response but produced no signal, reload, or subresource request. The correlation rejected an otherwise exact request when optional `parentFrameId` was omitted; accepting omission preserves every other scope check. Ordinary real-Chrome run `30563918442` reproduced the missing signal, and diagnostic run `30564634280` produced an empty owner-private trace: command-line fixture navigation raced fresh Manifest V3 registration. Fixed-delay run `30565374098` still produced no worker trace. Extension-page acknowledgement run `30566477975` and expanded-boundary run `30566813738` both made zero fixture requests and emitted no trace, proving that the extension page can itself run before the unpacked extension exists. DevTools target-gated run `30568262971` then opened one fixture document with no observer event, proving that target publication still precedes completion of the worker script. Run `30569114212` reached a terminal in-process marker after production and diagnostic listener registration, yet still made one root request with an empty trace. Run `30570286341` added an address-free native round trip and stopped before navigation, proving that Chrome for Testing 151 did not discover the exact manifest copied inside the temporary user-data directory. The current browser-specific user-level location is `Google/ChromeForTesting/NativeMessagingHosts`; the shared harness now installs only an owner-private exact manifest there for the disposable browser lifetime and refuses collisions or uncontrolled directories. Run `30571120394` reached exact native-host cleanup, confirming discovery, then exposed an over-strict attempt to remove a shared `Google` ancestor populated by Chrome. Cleanup now removes the exact manifest and empty directories it created, then stops at the first non-empty owner-controlled ancestor without deleting independent data. Run `30571398388` then exposed the unmasked readiness defect: the bounded diagnostic native manifest omitted Chrome's required `description` field, although the packaged production manifest already contains it. The diagnostic gate now constructs one complete tested manifest. Navigation uses `Page.navigate` on the single owned `about:blank` page. Protected qualification retains packaged executable identity; the ordinary contract retains its bounded stub. No routing, PF, DNS, Geph, installer, or system-network behavior changes. | Pass the ordinary real-Chrome contract, merge only with all checks green, then run the protected exact-main qualification once. Install only its exact artifact after both browser scenarios and cleanup pass. |
| 2026-07-29 | Disposable Wintun-to-selected-stack IPv6 UDP handoff | Merged and exact-main green; no workstation or production-host mutation | PR #265 merged as `9979889d82316f21701f1ef8304ffe3b8a11bb7d`; exact-main native AMD64/ARM64 run `30476588359`, CI `30476589552`, and audit `30476588735` passed. The isolated `raw_packet_udp_ipv6_v1` boundary leaves frozen IPv4 v1 unchanged while reusing its structured exchange result and error taxonomy. Fixed MTU, queues, burst, poll steps, one request/response, mandatory IPv6 UDP checksum validation, deterministic same-seed output, and fail-closed size/configuration checks are covered by five focused tests. The disposable real OS socket and exact `/128` Wintun route retain the captured Layer 3 packet, pass it through the selected stack, inject only the stack-emitted response, and reject any retained manual IPv6 response builder. The dependency remains dev-only; production host, default route, DNS, external proxy/PAC/VPN, external routes, and Discord/YouTube Geph behavior remain closed. | Add the separate TCP Wintun-to-selected-stack handoff; keep production composition as a later independent gate. |
| 2026-07-29 | Disposable Wintun-to-selected-stack IPv4 UDP handoff | Merged and exact-main green; no workstation or production-host mutation | PR #263 merged as `105551ec27f8139e455783b7ae2bf89d63812166`; exact-main native AMD64/ARM64 run `30472082661`, CI `30472083693`, and audit `30472083055` passed. The existing real Windows UDP socket and exact owned Wintun route retain the exact captured Layer 3 packet and pass it through a reusable bounded `smoltcp 0.13.1` boundary. Only the stack-emitted response packet is injected back into Wintun, so successful receipt by the real OS socket proves checksums and the native return path. Fixed MTU, queues, poll steps, one request/response, deterministic input, and structured errors keep the handoff fail-closed. The stack remains a dev-only qualification dependency; source and contracts reject production service-host composition, default-route/DNS/external proxy/PAC/VPN mutation, external route ownership, and every Discord/YouTube Geph edge. | Completed by the subsequent IPv6 UDP handoff entry; continue with the separate TCP handoff before production composition. |
| 2026-07-29 | Disposable Windows packet-flow architecture gate | Merged and exact-main green; no workstation or production-host mutation | PR #261 merged as `c154f2d880d1d4aad34c83c813a03f11006b5d4e`. Exact-main native run `30465700678`, CI `30465701374`, and audit `30465700386` passed. Each native runner executed the full frozen packet-flow contract and full stack/connector suite before the existing real Wintun lifecycle, exact-route, capture/injection, independent-route-owner, and cleanup gates. Review found that five transitive composition contracts were absent from the workflow path filters; the merged workflow tracks every contract consumed by either invoked suite in both the pull-request and main-push path lists, and the regression test requires both occurrences. This proves architecture and native-loopback behavior adjacent to real Wintun effects, not an integrated Wintun-to-stack path. | Add a test-only Wintun-to-stack packet handoff without composing the production SCM host. Keep production host networking as a later independent gate. |
| 2026-07-29 | Windows selected-stack/native-connector composition | Merged and exact-main green | PR #259 merged as `7abaf556dd98139b0fdcabce0f203f4e9a4a3005`; exact-main CI `30438309120` and audit `30438309270` passed. All three predecessors remain frozen. Client payload passes the existing byte-owner effect into the selected stack before the exact frame enters the existing bounded connector queue. Native backend reads use a separate bounded queue: an error precedes read progress, an accepted frame remains owned across selected-stack failure, and retry commits it once. Both directions revalidate flow, backend, and transport. The exact-flow reverse queue starts at packet-flow v1 sequence 1, rejects stale or skipped sequence before native read, and discards oversized UDP datagrams without advancing sequence. Numeric loopback and the in-memory Layer 3 pair are the only effects. Discord/YouTube and UDP remain excluded from Geph, and no production host or external network state is touched. | Qualify packet flow on disposable Windows AMD64 and ARM64 before any production composition. |
| 2026-07-29 | Protected incomplete-response fixture kept HTTP/1.1 socket open | Narrow fixture correction under review; protected cleanup passed; no artifact or workstation mutation | Protected run `30429690683` proved packaged resources, the daemon-free boundary, unchanged system network state, and complete owned-Geph initial/trayless/recovered Steam payload (`HTTP 200`, TLS 1.3, `67973` bytes). Its second Chromium scenario made one root request and then waited with no reload or subresources. The fixture advertised a larger `Content-Length` and `Connection: close`, but Python's `BaseHTTPRequestHandler` does not update its HTTP/1.1 keep-alive state from a response header. The socket therefore remained open and never produced the EOF required for Chrome's incomplete-response event. Explicitly set `close_connection` after writing the short body and require a real TLS keep-alive client to receive immediate `IncompleteRead` with the exact prefix. | Pass local, PR, and exact-main gates. After the next UTC-day account reset, run the protected workflow exactly once and install only if both Chromium scenarios, cleanup, and exact artifact publication pass. |
| 2026-07-29 | Windows native connector byte ownership | Additive numeric-loopback gate merged and exact-main green | PR #257 merged as `3b9075d8b63e12e9ce93b2a3ac973005f3d43c13`; exact-main CI `30427162038` and audit `30427162047` passed. A native TCP write is not a failure-atomic byte-owner effect because a successful prefix can precede a later error. Transfer the exact frame atomically into a bounded connector-owned queue, then commit exact positive TCP progress while retaining only the suffix. An error is permitted only before progress and retains the complete frame. UDP is one complete datagram. Revalidate the exact flow key, backend, and transport before each write so equal-backend flows cannot cross sockets. Local bypass admits only the local engine; geo exit admits Smart DNS or Geph; Discord/YouTube and UDP cannot use Geph. | Qualify selected-stack-to-connector composition and backend reads separately, then run disposable AMD64/ARM64 packet-flow gates before production composition. |
| 2026-07-28 | Protected owned-Geph/Chromium cleanup interleaving | Coordination fix qualified; later browser-contract correction awaits one post-reset protected run | PR #251 merged as main `8c6814fd6130d7b08e339d6d41eb37922a66973a`; exact-main CI `30396785782` and audit `30396784419` passed. The sole protected run `30397332251` built and verified the exact bundle, established the daemon-free boundary, then received the already-classified upstream `cannot get token: rate limited` failure after shared-secret authentication and tunnel establishment. Because the producer aborted after publishing `ready`, it began user-resource cleanup while the semantic consumer still owned the root daemon and Chromium native-host manifest. That produced secondary `root daemon boundary changed` and missing-manifest cleanup errors; the workflow's independent always-run cleanup still passed, and no artifact was uploaded. PR #252 retained a late abort until the exact private `release`; protected run `30411915972` subsequently passed all three owned-Geph payload phases and exact always-run cleanup, proving that ordering correction. | Keep the coordination fix frozen. The only remaining protected action is the single two-scenario run after the next UTC reset for the then-current live `main` containing product merge `45db4321bafe244c87986c4c08daf1c3afaf8bf2`; do not install before its exact artifact qualifies. |
| 2026-07-28 | Protected incomplete-response v2 runtime signal | Real Chrome contract corrected; local, PR, and exact-main gates passed; no artifact or workstation mutation | Protected run `30411915972` passed packaged resources, daemon-free setup, the frozen regional-denial scenario, all three account-backed owned-Geph payload phases, and final cleanup on `bebb6776b554a01a7885b889d6d98c2a405d570c`. The additive scenario failed before native messaging because real `webRequest.onErrorOccurred` omits `method` and `parentFrameId`, unlike the synthetic test event. PR #254 now correlates only an opaque request ID, tab, normalized hostname, and expiry from read-only `onBeforeRequest`, removes candidates on redirect/completion/final error, serializes ephemeral session operations, and retains the exact two-error allowlist. It merged as `45db4321bafe244c87986c4c08daf1c3afaf8bf2`; exact-main CI `30414420932` and audit `30414420883` passed. | Do not repeat completed focused, full, PR, or exact-main gates. After the next UTC-day account reset, dispatch exactly one protected run for the then-current live `main` after verifying that it contains product merge `45db4321bafe244c87986c4c08daf1c3afaf8bf2` and has green exact-main gates; install only if both browser scenarios and final cleanup publish that run's exact qualified artifact. |
| 2026-07-28 | Generic browser-owned incomplete-response evidence | Additive v2 implemented locally; no workstation mutation | The `xpersonatoy.com` curl error 18 exposed an HTTP-semantic failure that the transparent TLS relay cannot reliably infer from encrypted records. No host rule was added. Semantic signal v2 accepts only Chromium's exact top-level `ERR_CONTENT_LENGTH_MISMATCH` and `ERR_INCOMPLETE_CHUNKED_ENCODING` events, keeps the URL and raw error inside the extension, and sends one frozen `incomplete_response` signal for the browser-derived hostname. Static policy remains authoritative. A distinct owned-Geph probe requires a complete bounded 2xx/3xx HTTP response under one shared deadline; partial framing and ambiguous resets cannot learn the route. Success allows one same-host browser reload but never replays the already-failed transparent request. The protected main-only harness now contains independent generic v1 regional-denial and v2 incomplete-response fixtures, each requiring real account-backed owned-Geph confirmation, exactly one reload, complete CSS/JavaScript/image resources, and one ready callback. | Pass full local checks, PR CI/audit, exact-main CI/audit, then dispatch the protected workflow once for that merged SHA. Install only its exact qualified artifact after both semantic scenarios and cleanup pass. |
| 2026-07-28 | Exact protected artifact passes broad workstation smoke but exposes a generic partial first response | Exact rollback complete; next-connection recovery gap open | Main `8436ddfcfda6d3657912ec05674fb16ad17750d3` passed exact-main CI `30378302132`, audit `30378302209`, and the sole protected run `30379005119`. Protected artifact `8696275919` matched GitHub SHA-256 `d1929ddfc190450bc390026fc4af73bfc71b0510de110b288a363b6e42d0c1ec` and inner ZIP SHA-256 `fc6b974d544b43ee8335251a5fdf3ecec30a8171a9d9d9a400438260ae22f6bf`. The controlled install preserved DNS `111.88.96.50/51`, proxy/PAC, default route, global PF and the existing owned-Geph PID/hash; StatusV2 reported 10/10 healthy canaries. Discord updater/gateway, YouTube control and real Googlevideo media, ChatGPT, CrystalIDEA, Modrinth and Weather returned payload. The first `xpersonatoy.com` request ended with curl error 18 after a partial response. Exact rollback removed every root-owned component and restored the prior app. A direct post-rollback request timed out after 35 seconds with 13,672 bytes, proving an underlying alternate-route need rather than a healthy direct baseline. Once response bytes reach the client, the opaque encrypted request cannot be assumed replay-safe or moved to another backend. The daemon may use this evidence only for a later client connection. | Model the incomplete response as bounded generic evidence for the next connection. Where a browser companion can prove a top-level replay-safe navigation, allow at most one bounded reload through the existing authenticated signal path. Do not add `xpersonatoy.com` to policy, and keep Discord/YouTube, external network owners, and unverified Geph listeners excluded. |
| 2026-07-28 | Exact Googlevideo CDN stalls under direct-only workstation routing | Exact rollback complete; generic local-only correction under review | PR #246 merged as exact main `2b2b2529f3c81be168273b0bf3d0bdab27c1c407`; exact-main CI `30364706410`, audit `30364706201`, and account-backed protected qualification `30365257118` passed. Artifact `8690435788` matched GitHub container SHA-256 `9e679662eaadb7af6678890482dbb1d2dc412d11dc940b4b787748ba6f28e3c8` and internal release ZIP SHA-256 `07e0960e7409fd564947d5021043b904651950c253cbf62f7aa9286df124d9fd`. Two early workstation attempts found only transaction-harness issues and completed exact rollback: the first used an obsolete unavailable YouTube test video, and the second required the installed daemon path even though the product's valid root attestation may expose its hard-link witness for the same inode. The corrected transaction installed the exact artifact, reached active private-PF state, preserved DNS `111.88.96.50/51`, proxy/PAC, external PF owners, and owned Geph, and passed Discord gateway plus YouTube web/control. A valid `yt-dlp` media probe for `dQw4w9WgXcQ` loaded the YouTube page, Android player API, and JavaScript challenge, selected format 18, then timed out on both `manifest.googlevideo.com` and the exact `rr5---sn-ug5onuxaxjvh-n8v6.googlevideo.com` payload edge. The installed policy was `direct_passthrough/direct`, whose handler tries the exact system path once and closes on stall. The transaction immediately restored the previous app and removed the exact root daemon, private PF state, token, status, socket, attestation, witness, and root runtime; DNS, proxy/PAC, and owned Geph remained unchanged. The correction reuses the general `direct_first` route class: plain TLS remains first on every media connection, then only bounded local desync may run. Googlevideo remains excluded from Geph, Smart DNS, app-owned Xbox DNS, semantic promotion, and unknown-host learning. Shared Python/Rust policy, manifest, circuit, packaged classifier, canary, and real-handler contracts freeze that boundary. | Pass full local checks, PR CI/audit, exact-main CI/audit, and one protected account-backed run. Only then repeat the exact-artifact workstation transaction and require real Googlevideo payload before retaining the installation. |
| 2026-07-28 | Controlled exact-artifact workstation smoke exposed an owned-Geph re-admission race | Exact rollback complete; generic fix implemented locally | Main `ef211f9` passed exact-main CI `30356252558`, audit `30356252505`, and protected account-backed run `30356816810`. Artifact `8687069209` matched GitHub SHA-256 `e6a1b6e97487677cc7a13a0d547f50007b39a9eb261ded6716fdf3dbf5b2203c`. Its bounded workstation transaction committed with fresh active StatusV2 and preserved DNS `111.88.96.50/51`, proxy/PAC, external PF anchors, and the existing owned-Geph PID. Discord gateway/updater, YouTube control and real media, ChatGPT transport, and CrystalIDEA returned payload. The first generic unknown-host smoke, Modrinth, timed out during TLS. The root log showed `geo-exit backend unavailable` at `17:31:20` and the exact owned SOCKS backend back up at `17:31:23`; the request had no bounded way to survive that transition, and a previous 30-second backend hold could still reject new resources after an independent exact-host payload proof. The transaction therefore performed immediate exact rollback: the root daemon, label, plist, private PF state, token, status, socket, attestation, and witness are absent; the previous `0.1.9` app hash was restored; DNS and proxy/PAC remain unchanged; the pre-existing owned-Geph LaunchAgent remains PID `52893`. The generic correction separates complete exact-host proof from current backend readiness, permits only an already-proven unknown host to wait up to five seconds while actively probing the exact owned `:9954` backend independently of monitor cadence, rechecks listener conflicts throughout that wait, survives a concurrent background confirmation, and clears the old hold only after real exact-owned payload. Ordinary timeout, protected/direct/static policy, external or conflicting listeners, and network-wide failure still cannot authorize Geph. No Modrinth rule was added. | Pass full local checks, PR CI/audit, exact-main gates, and one new protected account-backed qualification. Only then stage the new exact artifact for another controlled complete-page workstation smoke. |
| 2026-07-28 | Protected semantic browser gate and bounded workstation authorization | Protected gate passed; workstation install blocked by transaction attestation | PR #243 merged as exact main `dde7224`; exact-main CI `30318303005` and audit `30318303014` passed. The sole main-only protected run `30318687293` proved account-backed owned-Geph initial, trayless, and recovered payload, sandboxed Chrome for Testing, one semantic signal and reload, complete CSS/JavaScript/image delivery, styled DOM, one browser-ready callback, and complete user/system cleanup. Exact artifact `8673106618` matched GitHub digest `1cee7cbd6c825e133522b9fbe2d56e9b60c13aefc5c6ecd30299b4037497e347`. Workstation preflight found the earlier app, root daemon, and owned Geph active with DNS `111.88.96.50/51`, proxy/PAC off, and healthy StatusV2. An unattended prompt timed out without privileged mutation. The first user-present transaction then exposed a missing previous-daemon backup in the temporary rollback harness and left a safe daemon-free baseline. A corrected transaction installed the exact daemon, but its unprivileged coordinator tried to hash the root-only installed binary and received `Permission denied`. Immediate privileged rollback published `root-rolled-back`, restored the previous app/tray exactly, preserved owned Geph and network settings, disabled and removed the root daemon, flushed only `com.apple/slipstream`, and removed the plist, token, status, socket, and runtime. Direct post-rollback probes received ChatGPT and CrystalIDEA HTTP responses; Discord timed out directly without local bypass. | Do not retry on the workstation. Verify installed-daemon SHA inside a disposable privileged transaction, export only owner-readable evidence, and prove the daemon-free rollback boundary before one later user-present attempt. |
| 2026-07-28 | Extensionless Chrome for Testing sandbox rendezvous | Protected harness defect isolated in run `30316469657` | The single post-UTC-reset run used exact main `3d58942`, authenticated the owned Geph account, admitted the owned listener, and passed final cleanup. Browser qualification failed because the hosted action exposes Chrome for Testing as an extensionless `arm64` bundle while the harness's private `.app` linked only to that bundle's `Contents`. LaunchServices started the user-owned main process, but its sandboxed helpers resolved the source executable outside the apparent `.app`, received `Permission denied` from `com.google.chrome.for.testing.MachPortRendezvousServer`, repeatedly terminated the network service, and never completed the semantic fixture. A symlink alias is therefore not a valid bundle identity boundary. The follow-up copies the complete validated bundle into the fresh owner-private `.app` and uses that copied executable path for launch, admission, diagnostics, and exact cleanup. No product route or workstation state changed. The codebase graph timed out during discovery, so the investigation used the documented narrow `rtk` fallback. | Pass targeted and full tests, ordinary PR and exact-main gates, then dispatch one protected run for the new exact main SHA. Install nothing unless owned-Geph payload, Chromium semantic reload/resources/callback, and complete cleanup all pass. |
| 2026-07-27 | Protected Geph account authentication rate limit | External gate identified in run `30308703809` | The exact-main artifact reached the ownership-verified Geph listener, but all SOCKS requests stalled while the private client log reported `cannot get token: rate limited` and an overall dial/mux/auth timeout. In pinned Geph client `0.3.0`, `auth.rs` formats broker failures as `cannot get token: {e}` and retries failed token refreshes every ten seconds. The corresponding official source at commit `5334875465f001246380693889a381f9866b6ee6` increments `LOGIN_COUNT_CACHE` by user and UTC day and returns `AuthError::RateLimited` after more than 20 requests for ordinary accounts. Repeated qualification can therefore consume the same finite external budget. Run cleanup still proved the user and system paths absent. This is neither a target-site failure nor routing-regression evidence. | Preserve the safe phrase in redacted diagnostics, stop the gate immediately when it appears, and run the protected workflow only once after the upstream UTC-day bucket resets. Do not install on a workstation until the complete protected browser gate passes. |
| 2026-07-27 | Owned-Geph listener is healthy while every independent HTTPS canary stalls | Diagnostic follow-up after protected run `30305179518` | Exact-main CI and audit passed. The protected run established exact LaunchAgent/PID/executable/config/listener ownership and later proved complete cleanup, but Steam, Cloudflare, and Wikipedia each timed out without a usable HTTPS response. This is not evidence that the production config has never worked: run `30298855867` used the same config and recorded Geph artifact and returned complete 67,973-byte Steam payloads in the initial, trayless, and recovered phases. No production Geph code changed between those commits. The gate must preserve private logs long enough to report a bounded secret-redacted tail and must distinguish SOCKS CONNECT, TLS handshake, request write, and response timeout before any routing change is considered. Codebase-memory MCP again returned `Transport closed`, so discovery used the documented narrow `rtk` fallback. | Pass the diagnostic-only PR, rerun protected main, then fix only the evidenced broker/auth/tunnel/probe layer. Keep the workstation untouched until the complete protected browser gate passes. |
| 2026-07-27 | Protected owned-Geph payload portfolio and failure cleanup | Narrow follow-up after protected run `30301572440` | Exact-main packaging and the daemon-free boundary passed, but the sole Steam HTTPS canary timed out before browser launch. This is insufficient evidence that the owned tunnel as a whole failed and makes one remote site an unnecessary single point of failure. The gate now rotates among independent HTTPS payload canaries while retaining the requirement for a complete HTTP response over verified owned SOCKS/TLS. The same failure exposed a retained exact Chromium native-host manifest because tray startup registered it before the browser harness began; user-level cleanup now removes it only after exact UID, mode, packaged path, host identity, transport, and frozen-origin validation. Codebase-memory MCP again returned `Transport closed`, so discovery used the documented narrow `rtk` fallback. | Pass ordinary PR and exact-main gates, rerun protected CI, inspect all semantic and cleanup evidence, then consider the controlled workstation install. |
| 2026-07-27 | Chrome for Testing GUI bootstrap and LaunchServices | LaunchServices composition merged; extensionless runner bundle compatibility isolated | PR #238 and exact-main CI `30298212955` passed with sandboxed LaunchServices launch and exact cleanup. Protected run `30298855867` passed real account-backed owned-Geph initial, trayless, and recovered payload (`HTTP/1.1 200 OK`, 67973 bytes), external-listener preservation, final cleanup, and unchanged system state. The browser still failed before launch because LaunchServices canonicalized the whole-bundle `.app` symlink back to the extensionless `arm64` root and produced `kLSNoExecutableErr (-10827)`. The narrow follow-up creates a real owner-private `.app` directory in the disposable profile and links only `Contents` to the source bundle. The same wrapper shape passed a local LaunchServices launch while process ownership stayed on the resolved source executable. Codebase-memory MCP again returned `Transport closed`, so discovery used the documented narrow `rtk` fallback. | Pass ordinary PR and exact-main gates, then rerun protected CI and require sandboxed learned exact-host routing, one reload, complete CSS/JavaScript/image delivery, DOM marker, browser-ready callback, and exact cleanup. |
| 2026-07-27 | Branded Chrome packaged semantic gate | Test-composition defect isolated by protected run `30261221677`; follow-up under review | The exact-main GUI harness independently passed real owned-Geph payload, trayless continuity, recovery, and cleanup, but Chrome 148 never requested the fixture. Branded Chrome 137 and later ignore `--load-extension`, so the frozen unpacked companion was not loaded. A fresh `--user-data-dir` also requires the exact packaged native-host manifest inside that profile's `NativeMessagingHosts` directory. The qualification follow-up uses pinned Chrome for Testing and an exact private copy of the installed manifest. It changes no product route, browser detector, external network setting, or production distribution assumption. | Pass ordinary PR and exact-main gates, then require the same learned exact-host route, one reload, complete CSS/JavaScript/image delivery, DOM marker, browser-ready callback, and fail-closed cleanup in a new protected exact-main run. |
| 2026-07-27 | Headless Chromium with unpacked MV3 native messaging | Rejected by protected run `30258690591` | The exact-main packaged run opened and rendered the first regional-denial fixture, while owned Geph payload and recovery remained healthy, but the extension did not send the native message or reload before timeout. Headless page rendering is therefore not evidence that the MV3 native-messaging path is active. Use GUI Chrome in the disposable runner's real user session and require a same-origin ready callback emitted only after the second document, CSS, JavaScript, image, and DOM mutation complete. Keep exact UID/process-group cleanup and a fresh owner-only profile. | Qualify the GUI composition on a new exact-main protected run; do not relax the learned-route or resource-completeness requirements. |
| 2026-07-27 | Codebase graph during packaged Chromium qualification | Tooling unavailable in this session | The codebase-memory graph returned `Transport closed` before discovery, so this pass used narrow `rtk` searches and targeted source reads. No architecture or routing conclusion was inferred from the graph failure. | Repair or re-index the graph separately, then resume graph-first discovery on the next code investigation. |
| 2026-07-27 | Safari semantic companion | Unsigned source and package build implemented; runtime sandbox gate open | Apple's Safari WebExtension model routes `sendNativeMessage` only to the native app extension embedded in the containing app. Slipstream therefore reuses the Chromium detector and frozen signal object, derives hostname from Safari-owned top-level sender metadata, then revalidates and forwards a single bounded little-endian frame from Swift to the existing owner-only daemon socket. A fresh project generated by Apple's current `safari-web-extension-packager`, with the Xcode 15 `safari-web-extension-converter` name as a compatibility fallback, compiles as a macOS 13 app plus `.appex` without signing. Xcode still registers normal app build products with LaunchServices, so the build script unregisters only its exact generated containing app, including the embedded extension, on every exit; it never opens or enables either one. The companion is not installed or bundled into Slipstream. Compilation cannot prove that the signed Safari extension sandbox may connect to `/var/run/slipstream-semantic.sock`. | Build a disposable signed container, enable it only in an isolated Safari profile, prove exact signal/confirmation/reload plus negative privacy cases, and decide whether the companion ships as a separate app or an embedded signed extension. |
| 2026-07-26 | Chromium semantic companion | Preview implemented; not installed | A generic MV3 detector can recognize strong regional-denial semantics locally without hostname rules, then pass only a fixed category and confidence to an exact-origin native host. The browser-owned sender supplies the hostname; the daemon independently confirms that owned Geph clears the denial before learning, and one same-host delayed reload completes the autonomous flow. This does not cover Safari and does not authorize routing from page text alone. | Qualify a packaged app plus real Chrome on a disposable profile, publish through a reviewed extension channel, then build the separately signed Safari container around the same detector and frozen contract. |
| 2026-07-26 | Owned Geph control plane stays ready while payload delivery stalls | Qualified and merged in PR #222 | Runtime A/B evidence showed `xpersonatoy.com` and direct SOCKS payload probes stalling while the owned process, control RPC, and verified `:9954` listener remained up. Exact LaunchAgent restart restored full payload and fresh-browser loads. Process/listener readiness is therefore necessary but not sufficient backend health. Repeated hard payload failure across multiple geo-exit hosts may feed the existing ownership-verified drain-and-restart reducer even without a recent wake; soft canaries never do. Evidence from external or non-owned listeners is discarded. After a verified owned backend down-to-up transition, at most four still-valid generic exact-host candidates have only their failed confirmation cooldown cleared and are rescheduled; protected/static policy remains excluded. | Qualify only the exact merge artifact when workstation installation resumes. Preserve independent canaries, exact ownership, drain-before-restart, and external-state non-mutation. |
| 2026-07-26 | Browser receives a successful page whose content is a regional-denial message | Contract merged in PR #223; bounded daemon adapter under review | Transparent TLS routing sees SNI and encrypted record lifecycle, not the HTTP path, status semantics, DOM, or text. It cannot reliably distinguish a real page from “not available in your area” without decrypting traffic, and Slipstream will not install a MITM root certificate. The language-neutral v1 contract accepts only a normalized non-IP hostname, fixed regional-denial category, bounded confidence/freshness, top-level scope, and replay identity. Unknown or privacy-expanding fields fail closed. Direct, direct-first, local-bypass, reviewed geo-exit, stale, replayed, low-confidence, subframe, and backend-unavailable signals cannot request an action. The daemon adapter uses lifetime-supervised owner-only `0600` Unix IPC with bounded replay/cooldown state and current-policy reclassification. It does not inject the host into the transport-failure candidate map. Instead it performs a distinct exact-host HTTPS GET through the exact owned Geph and learns only when the response is usable and no longer carries bounded regional-denial semantics. The signal itself never changes policy and no hostname enters StatusV2. | Pass full gates and review for the daemon adapter. Then add an explicit Chromium extension plus exact-origin native-messaging host; the service worker must derive host from the browser-owned sender tab and forward no path/query/text/body/cookie/form data. Keep Safari as a separate containing-app/app-extension/signing gate; do not add `weather.com` or phrase-specific host rules. |
| 2026-07-26 | Unknown host delivers an initial TLS payload and then closes before required browser resources complete | Generic exact-host correction implemented locally; full gate pending | The exact PR #220 artifact loaded Modrinth in fresh Chrome with its document, Nuxt CSS/JS, API, fonts, images, and nonblank DOM, proving the zero-payload ladder without a host rule. Crystalidea exposed the next transport shape: its main document and stylesheet could succeed while same-origin JavaScript and images failed with `ERR_CONNECTION_CLOSED`. Direct curl of `assets/js/all.js` ended with code 18 after 16,105 body bytes plus 279 header bytes, exactly 16 KiB, while 167,039 declared bytes remained. The relay swallowed upstream resets, and `_handle_impl` cleared failure state whenever the server ended first after complete TLS records. The correction is generic and exact-host scoped: within the first 32 KiB and 10 seconds, reset/incomplete-record evidence advances the next retry immediately; an orderly complete-record EOF requires two same-host, same-stage observations within five minutes. Real loopback qualification records direction-completion timestamps before transport closure can wake the peer task, and downstream write failure is excluded as browser cancellation rather than server evidence. Large or late closes clear provisional evidence. It never replays a stream after bytes reached the browser, changes static policy, or learns Geph from one close. Discord, YouTube, Googlevideo, direct/reviewed routes, no-SNI traffic, external Geph, and external network settings remain excluded. | Pass full Python/Rust suites and packaged CI, install only the exact merge artifact, then require complete first-load and retry CSS/JS/image plus styled-DOM behavior in fresh Chrome and Safari. Verify that only the exact unknown host advances and that DNS/proxy/PAC, Discord, YouTube, and ChatGPT remain unchanged. |
| 2026-07-26 | Packaged uninstall after qualification plist rewrite | Qualified and merged in PR #220; exact artifact installed | The first packaged run failed with `cleanup incomplete: launchd job remains loaded` because cleanup retried only plist-path `launchctl bootout` after the qualification plist had been atomically rewritten. Cleanup now addresses `system/dev.slipstream.tproxy` directly, falls back to the plist path for compatibility, and polls for exact job absence before any verified PID can be signalled. The complete packaged lifecycle passed on PR and main; the installed daemon and Geph hashes match the exact main bundle. | Preserve the disposable install/restart/uninstall gate and exact-service absence proof. |
| 2026-07-26 | Unknown-host zero-payload routing and browser completeness | Qualified, merged in PR #220, and installed from exact main | Modrinth supplied generic evidence: the system-selected TCP route closed during TLS, while the ownership-verified bundled Geph returned HTTP/2 200. The correction added no Modrinth rule. For any eligible unknown TLS host, the buffered first flight may continue in the same request only while no server byte has reached the client, following `exact system -> per-connection app DNS -> local strategies -> verified owned Geph`. Geph requires confirmed closes from system and app-owned Xbox DNS, every started candidate in at least two distinct local strategies, a clear network-wide guard, and a real owned-Geph payload. Fresh Chrome subsequently loaded the document, Nuxt CSS/JS, API, fonts, images, and nonblank DOM. Protected routes and external network owners remain excluded. | Preserve fresh-profile complete-page qualification. Design scoped QUIC handling separately; never add a global UDP/443 block. |
| 2026-07-26 | Generic browser page can load its document while mandatory same-origin assets truncate inside a later TLS record | PR #219 installed; incomplete-record path qualified, complete-record early close handled separately above | The root daemon remained continuously active before, during, and after the reported Chrome white page and Safari failure, so log inspection did not create the outage. The main document was insufficient evidence: `crystalidea.com/assets/css/all.css` repeatedly stopped inside a later TLS record. System, app-owned Xbox DNS, public DNS, and all six local strategies used the same edge and failed in that shape; ownership-verified bundled Geph returned the complete asset. PR #219 incrementally parses bounded TLSCiphertext framing and requires separate incomplete-record proof from system, Xbox, and two local strategies plus the network-wide guard and exact owned-Geph payload proof. Its exact installed artifact then exposed the distinct complete-record server-first cut documented above. Static policy remains authoritative; Discord, YouTube, direct routes, external Geph, and external DNS/proxy/PAC/VPN cannot enter or be changed by either path. | Keep incomplete-record and bounded server-first evidence as separate contracts; qualify the latter on exact CI/artifact/browser state before merge. |
| 2026-07-25 | Generic Safari page stalls loop between system destination and Xbox DNS | Superseded by real browser-resource evidence on 2026-07-26 | The original system path was already degraded after clean uninstall, but Slipstream's recovery state machine also looped after Xbox failure. PR #215 made generic unknown traffic advance through bounded `system destination -> app-owned Xbox DNS -> local DoH/strategy ladder` states; all three stages were observed on the exact-main installed artifact without Geph or external-state mutation. System, Xbox, and public DNS all returned `173.230.144.164` for `crystalidea.com`. Its synthetic uncompressed HTTP/2 response still stalled after 16,366 of 21,726 bytes, while the browser-like compressed main-document request completed with 5,605 bytes in 0.819 seconds. The later real browser failure showed that mandatory same-origin CSS/JS still stalled, so main-document completion was not sufficient qualification. | Preserve the ordered local recovery regression, but use mandatory subresource and DOM evidence for browser qualification. |
| 2026-07-25 | Historical daemon file-descriptor exhaustion in retained log | Historical; not reproduced in the current exact-artifact session | Older 2026-07-14 lines contained repeated `OSError: [Errno 24] Too many open files`. The 2026-07-25 launchd job used a 16,384 descriptor limit and the failure did not recur during the current smoke. Keep this as a separate lifecycle/soak finding; it is not evidence for the current partial-payload stall. | Add descriptor-use observation to a later soak test if the symptom recurs; do not change routing policy from historical evidence alone. |
| 2026-07-25 | YouTube page succeeds while media TLS fails under installed Slipstream | Qualified on exact main and the installed workstation artifact | The workstation smoke reached YouTube control through local desync, then ten actual `yt-dlp --test` media attempts failed inside the old transparent handling with `SSL: UNEXPECTED_EOF_WHILE_READING` or `SSLV3_ALERT_UNEXPECTED_MESSAGE`. After prepared uninstall, the exact captured `*.googlevideo.com` URL worked over the unchanged system route. PR #214 split the protected family: `youtube.com` and control/static families remain `local_bypass/fake_only`; `googlevideo.com` is exact `direct_passthrough/direct`. Shared Python/Rust/Windows contracts, packaged classification, exact-main CI, and a real installed `yt-dlp --test` Googlevideo download now pass. Both families remain prohibited from Geph, Smart DNS promotion, and external-state mutation. | Keep the shared contracts and exact-main media gate; do not collapse control and media back into one strategy. |
| 2026-07-23 | Windows capture-bound IPv6 fragment input | Additive effect-free composition qualified; native effects closed | Classify through frozen capture v4 before touching fragment state. Bind every retained assembly to one exact capture generation, flow, tuple, transport, and policy result. Reject cross-flow identification collisions without eviction, require classified ports on the first fragment and completed packet, and expire state at the earlier capture-evidence or fragment deadline. With capture v4, the effective maximum is five seconds rather than the normalizer's standalone 60 seconds. Atomic fragments remain stateless even on collision or full capacity. | Add native connector effects as a separate disposable gate; do not instantiate this harness in the production host. |
| 2026-07-23 | Windows byte-owner registry causality | Exact bounded full-registry cursor qualified | Retain the complete latest packet-flow registry after every successful owner operation. Exact unrelated transitions must pass through reconciliation and advance the same cursor. Reject later staging or cleanup from a target-only predecessor that omits that progress, even when the owned target flow itself is unchanged and the stale event freshly reduces. | Preserve the cursor boundary in the selected-stack effect adapter. |
| 2026-07-23 | Windows byte-owner final acknowledgements | Exact effect path and terminal-history pruning qualified | Reject `Forwarded` through generic reconciliation while an owner exists. Commit it only through the injected effect path after exact reducer preflight. If the exact acknowledgement drains and terminalizes the flow but bounded terminal history immediately prunes it, run the effect and release the owner only when both directional queues are empty; never discard remaining bytes. | Keep this invariant in the selected-stack effect adapter. |
| 2026-07-23 | Windows userspace payload ownership | Pure bounded byte owner implemented; selected-stack execution and production composition closed | Open one byte owner only from a current original-tuple binding, the exact packet-flow admission capability retained by that binding, and the complete reducer-issued backend-open and idle-deadline command set; another independently valid destination or request cannot substitute merely because its flow key matches. Every later payload or active reconciliation transition must equal a fresh reduction from its supplied full predecessor and configuration while preserving the complete bound admission. Actual payload enters fixed directional queues only when the supplied predecessor equals the owner's last full packet-flow state, the resulting directional queue grows by the declared length, and flow key, direction, sequence, and length agree. The accepting transition must also contain exactly the permitted forwarding command set, which the frame retains as authorization. This rejects unrelated idle refreshes, caller-constructed commands, and forged public transition state as acceptance evidence. Delayed client payload remains owned and non-forwardable until `BackendReady` supplies an exact one-to-one authorization for the retained queue. Before an injected atomic effect may borrow the front payload, the exact `Forwarded` acknowledgement must reduce successfully from the current full registry and global watermark. Effect failure retains the bytes unchanged; success removes them, advances the retained packet-flow state, and returns the preflighted event. This prevents an unrelated newer flow from making an already-applied effect non-monotonic afterward. Completed prefixes cannot replay and bounds derive from packet-flow configuration. Ordinary terminal cleanup removes only the exact inactive flow; generation retirement removes only flows covered by packet-flow's retired-generation high watermark. Before either path releases bytes, its transition must exactly equal a fresh frozen-v1 reduction from the supplied full registry, including unrelated-flow progress. The frozen selected-stack contract identity is cross-checked, but no `smoltcp`, Wintun, socket, route, DNS, proxy, PAC, VPN, process, service, or production-host effect is linked. | Add a test-only selected-stack effect adapter in the separate evaluation crate. Separately qualify IPv6 fragment input and native backends before production composition. |
| 2026-07-23 | Windows original five-tuple binding | Pure versioned binding implemented; stack execution and production composition closed | Capture v4 extends frozen v3 only after policy classification and retains the original client source IP/port while preserving prior passthrough semantics. It reuses packet-egress's usable-unicast predicate, so link-local and reserved source ranges never become tuples. Userspace-flow-binding v1 joins it to an existing frozen packet-flow-v1 admission only when capture generation, flow ID, transport, destination address/port, IP family, policy, and expiry match, then retains that exact admission capability for downstream open verification. The client source is explicitly not inferred from packet-flow v1's outbound egress source. Language-neutral vectors cover exact binding and every mismatch. The later byte-owner v1 consumes the retained capability and owns payload without changing the original tuple. No `smoltcp`, Wintun, socket, adapter, route, DNS, proxy, PAC, VPN, process, service, or production-host effect is present. | Add a test-only selected-stack effect adapter. Separately qualify IPv6 fragment input before any production-host composition. |
| 2026-07-23 | Windows userspace TCP/UDP stack selection | Selected for effect-free bounded evaluation; production composition closed | Pin `smoltcp 0.13.1` with exact features and checksum in a separate Rust 1.91 test crate. A deterministic fake Layer 3 link with fixed queues and buffers qualifies IPv4/IPv6 TCP, IPv4/IPv6 UDP below the relevant MTU, IPv4 fragmentation/reassembly, and checksum rejection. `ipstack 1.0.1` was rejected because its accepted-stream and packet ownership uses unbounded Tokio channels; `tun2proxy` was rejected as a composition because it owns route, DNS, and proxy behavior outside Slipstream's policy boundary. The selected `smoltcp` version does not emit oversized IPv6 packets. Capture v4, userspace-flow-binding v1, and byte-owner v1 subsequently close the original tuple and payload-lifetime gaps without changing frozen packet-flow v1. | Add a test-only effect adapter in the evaluation crate. Separately qualify IPv6 fragment input, native backends, AMD64/ARM64 packet flow, and lifecycle before production-host composition. |
| 2026-07-22 | Closed Windows IPv6 packet capture and injection | Qualified on PR #196 head, native AMD64/ARM64; exact-main pending | The IPv6 gate reuses the four explicit disposable gates and the already-qualified two-adapter topology: exact `/128` addresses on separate baseline and capture adapters, one owned test-only `/64` baseline route, and one competing owned destination `/128`. A socket bound to the capture source sends one fixed UDP request; the fixture accepts only the exact IPv6 header, addresses, ports, lengths, and payload from that capture session, then injects a synthetic response with the mandatory IPv6 UDP pseudo-header checksum. One absolute deadline covers send, capture, injection, and receive. Exact-route recovery plus explicit removal of the broader route, both addresses, sessions, and adapters remain mandatory. No external endpoint, default route, backend, production-host composition, DNS, proxy, PAC, or VPN state is involved. Native AMD64/ARM64 passed in [run 29954282655](https://github.com/aiwaki/slipstream/actions/runs/29954282655), required/package gates in [run 29954282730](https://github.com/aiwaki/slipstream/actions/runs/29954282730), and audits in [run 29954282707](https://github.com/aiwaki/slipstream/actions/runs/29954282707). | Merge the clean exact head and rerun on exact main. Keep forwarding, pre-existing-flow safety, crash removal, and external-VPN coexistence separate. |
| 2026-07-22 | Closed Windows IPv4 packet capture and injection | Qualified on exact main, native AMD64/ARM64 | The first packet-delivery effect remains inside the four-gate disposable Wintun fixture. One socket bound to the fixture-owned `192.0.2.20/32` sends a fixed UDP request through one owned exact `/32` route. The test reads only the matching Wintun session ring, accepts only the exact IPv4 source, destination, ports, lengths, and payload, injects one checksum-valid synthetic response through that same session, and requires the original socket to receive the exact response within one shared three-second deadline. Route recovery and explicit absence of the exact route, address, session, and adapter remain mandatory even when the active probe fails. There is no external server, default route, backend, production-host composition, DNS, proxy, PAC, or VPN effect. The exact selected test and fixture lint passed on both architectures on PR head in [run 29951216211](https://github.com/aiwaki/slipstream/actions/runs/29951216211) and on the exact merge commit in [run 29952406839](https://github.com/aiwaki/slipstream/actions/runs/29952406839); required/package and audit gates passed on exact main in [run 29952406818](https://github.com/aiwaki/slipstream/actions/runs/29952406818) and [run 29952406838](https://github.com/aiwaki/slipstream/actions/runs/29952406838). | Keep the exact-main gate required. Qualify IPv6 delivery separately before forwarding, pre-existing-flow, crash-removal, or external-VPN claims. |
| 2026-07-20 | Windows no-payload IPv6 socket selection under a competing exact route | Qualified on exact main, native AMD64/ARM64 | IPv6 uses [`IPV6_UNICAST_IF`](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ipv6-socket-options) with the interface index in host byte order, unlike IPv4's network-order setter. The closed fixture creates two unique Wintun adapters and assigns each one exact `/128` source address. It separately owns one fixed public `/64` baseline route so address creation cannot implicitly create the same controlled prefix, while the production-tested exact-route owner alone creates the competing destination `/128`. The probe reads back the exact interface option, binds the retained baseline source, and performs UDP `connect` without `send` or `recv`. Success requires the route observer to select baseline, then capture, then the identical baseline again, followed by explicit absence of the exact route, broader test route, both addresses, sessions, and adapters. The new broader route exists only in this three-gate disposable fixture, is not a default route, and never enters production. No DNS, proxy, PAC, VPN, backend, or remote payload is touched. Both architectures and strict fixture lint passed on PR head in [run 29745253970](https://github.com/aiwaki/slipstream/actions/runs/29745253970) and on the exact merge commit in [run 29773208168](https://github.com/aiwaki/slipstream/actions/runs/29773208168); required/package and audit gates passed on exact main in [run 29773207895](https://github.com/aiwaki/slipstream/actions/runs/29773207895) and [run 29773208142](https://github.com/aiwaki/slipstream/actions/runs/29773208142). | Keep the exact-main gate required. Qualify actual packet delivery separately; do not call this external-VPN coexistence or production loop avoidance. |
| 2026-07-20 | Windows no-payload IPv4 socket selection under a competing exact route | Qualified on exact main, native AMD64/ARM64 | The feature-only exact-route owner accepts a one-shot read-only active-probe callback. That public callback entrypoint enforces the third socket-binding CI gate itself, while the probe-free exact-route wrapper retains the original two-gate admission. After fresh route attestation, the fixture creates one IPv4 UDP socket, sets [`IP_UNICAST_IF`](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options) with the retained baseline interface index in network byte order, requires `getsockopt` to return that exact index in host byte order, binds the retained baseline source, and performs a UDP `connect` to the exact destination without `send` or `recv`. The active facts simultaneously prove that ordinary route selection points at the Wintun capture identity and its separately owned `192.0.2.2/32` source. Probe failure still runs exact route cleanup and a baseline recovery observation before it is returned; if both fail, the recovery failure is primary and retains the probe failure. The native fixture injects one probe failure before the successful socket proof, then explicitly removes the address and adapter. The socket code exists only in the disposable integration test. It does not enter the route owner or production SCM host and does not touch a default route, DNS, proxy, PAC, VPN, backend, or remote payload. The exact selected test passed on both architectures on PR head in [run 29739433700](https://github.com/aiwaki/slipstream/actions/runs/29739433700) and on the exact merge commit in [run 29741495033](https://github.com/aiwaki/slipstream/actions/runs/29741495033); required/package and audit gates passed on exact main in [run 29741495030](https://github.com/aiwaki/slipstream/actions/runs/29741495030) and [run 29741495046](https://github.com/aiwaki/slipstream/actions/runs/29741495046). | Keep the exact-main fixture required. Qualify packet delivery separately; do not call no-payload selection external-VPN coexistence or production loop avoidance. |
| 2026-07-20 | Exact-route observation on a bare Wintun adapter | Qualified on PR-head native AMD64/ARM64 | The first disposable route-owner run created and verified its exact route, but the post-activation `GetBestRoute2` observation failed with Win32 code `1232` on both architectures. A newly created Wintun adapter has no usable source address by itself; the official Wintun example likewise obtains the adapter LUID and creates a unicast address before packet use. The corrected native fixture creates only `192.0.2.1/32` on its uniquely named disposable adapter through the exact unicast-address row APIs. Mere row presence is not readiness: Windows may report the address as DAD-tentative, so the fixture polls the retained row until its exact interface/address key and `/32` remain unchanged, `DadState` is `Preferred`, and `SkipAsSource` is false. Only then does it run the separately owned exact-route transaction, explicitly delete the retained address row, and prove absence within five seconds. A readiness timeout, lookup error, or vanished row also triggers the same explicit bounded removal before the readiness error is returned; both failures are retained if cleanup also fails. Address APIs remain forbidden in the route owner and production host; `Drop` is only best-effort compensation. The corrected gate passed native AMD64 and ARM64 in [run 29734712632](https://github.com/aiwaki/slipstream/actions/runs/29734712632). | Keep the DAD-safe exact-address and exact-route cleanup gate required. Proceed to socket binding only through a separate disposable fixture. |
| 2026-07-20 | Windows packet egress and loop-avoidance boundary | No-payload IPv4/IPv6 selection qualified; packet delivery remains closed | Windows exposes separate IPv4 and IPv6 per-socket interface selection, while Wintun exposes a stable adapter LUID that can be converted back to the current index. Installing the owned capture route is itself an expected route-epoch transition, so equality between the pre-capture and active epochs would reject every valid plan. The corrected contract pairs fresh pre-capture route evidence with an exact owned activation from that baseline epoch to the current epoch and binds both to the capture generation, destination, exact host prefix, unchanged currently selected source address, and unchanged LUID/index identities. Every later route change invalidates the plan. It always rejects the capture interface and preserves any other system-selected interface, including an external VPN, without classifying or mutating it. IPv4 stores the interface index in network byte order and IPv6 in host byte order. The module has no route query, notification, socket, adapter, route, backend, or production effect. The disposable owner preserves structured Win32 data from route observations, keeps the original activation failure primary when route-epoch invalidation also fails, and makes an unproven cleanup failure primary while retaining both rendered causes. | Keep no-payload selection required. Qualify closed IPv4/IPv6 packet delivery separately before pre-existing-flow, bounded-removal, and external-VPN coexistence gates. |
| 2026-07-20 | Abrupt Wintun owner-process termination | Qualified on exact-main native AMD64/ARM64 runners | The fixture spawns only its exact integration-test executable. The child independently admits the pinned DLL, creates one unique `SlipstreamCI-Crash-*` adapter and minimum session, and atomically publishes its exact adapter name and PID. The parent proves that name is live, terminates only the retained child handle without running Rust destructors, waits for that exact process, and accepts success only after `WintunOpenAdapter` reports the unique name absent within 30 seconds. A 90-second child fail-safe exits without destructors if the parent itself fails. The gate performs no process-name search, adapter/driver deletion, route or address configuration, or DNS/proxy/PAC/VPN mutation. Both native architectures passed in PR [run 29713791755](https://github.com/aiwaki/slipstream/actions/runs/29713791755) and exact-main [run 29714575179](https://github.com/aiwaki/slipstream/actions/runs/29714575179). | Keep the cleanup subgate required. Continue with separate loop, activation, removal, and VPN-coexistence proofs. |
| 2026-07-20 | Wintun native lifecycle and partial artifact delivery | Qualified on exact-main native AMD64/ARM64 runners | A direct download of the pinned 750,540-byte Wintun archive exited successfully after writing only 16,366 bytes and produced no ZIP central directory. The existing artifact admission would reject it, but transport exit status alone is therefore not download evidence. The native fixture retains the exact read-only admission while loading only the matching-architecture DLL, creates one unique adapter, starts/ends a 128 KiB session, and removes only that adapter. Its workflow retries boundedly and accepts the archive and DLL only after exact length and SHA-256 checks. It never calls `WintunDeleteDriver` or configures routes, addresses, DNS, proxy, PAC, or VPN. The first native run proved that Wintun 0.14.1 reports an absent adapter as `ERROR_NOT_FOUND (1168)` on both x64 and ARM64; the pre/post proof accepts only that code or `ERROR_FILE_NOT_FOUND`, and every other open failure remains fatal. The corrected fixture passed in PR [run 29712583287](https://github.com/aiwaki/slipstream/actions/runs/29712583287) and exact-main [run 29713033740](https://github.com/aiwaki/slipstream/actions/runs/29713033740). | Keep this compatibility subgate required. Do not infer capture or routing readiness from it. |
| 2026-07-20 | Packaged qualification used a superseded Geph release | Root cause proven; workflow fix under CI | `ci.yml` and `owned-geph-qualification.yml` derived only `geph-vendor-0.3.0`, while `vendor/geph/SOURCE.json` records revision `1` and `build-app.yml` correctly uses `geph-vendor-0.3.0-r1`. GitHub labels the unrevisioned release superseded; its `geph5-client` SHA-256 is `a1df14cb...`, while r1 is `3299d20f...`. The previous packaged lifecycle therefore qualified the macOS/PF lifecycle around a different Geph binary than the release path. A coincident GitHub `503` exposed the mismatch. Every workflow download now derives the immutable revisioned tag and uses one bounded retry helper that publishes no partial output. | Disqualify the downloaded `140598b` app from workstation testing. Require the exact corrected merge commit to pass packaged lifecycle with r1, then download that artifact without launching it. |
| 2026-07-20 | Packaged daemon blocked before first StatusV2 during controlled install | Root cause reproduced; workstation rollback clean; bounded startup fix under qualification | Exact artifact `c07ade34` started its listener and standalone Telegram-proxy check, then emitted no later session line before the installer reported `status missing`. The private anchor had not armed. Workstation evidence showed synchronous system DNS could stall on the first neutral target while a later target was directly reachable. The resolver ran in the daemon process with no timeout, and `amain()` wrote its first status only after awaiting the whole PF qualification. System-DNS lookups now run under the console user in killable child processes with per-target limits and one monotonic preflight budget. Startup publishes a probe-free `dormant` snapshot immediately after listener creation; regular status consumes cached DNS diagnostics, whose background refresh uses the same bounded resolver helper. A real sleeping child proves timeout and process disappearance. The packaged lifecycle now blackholes the first neutral target at the macOS resolver layer, captures the already-published status at that query, requires a later target to activate, and rejects a surviving helper. | Pass full Python/Rust checks and the exact packaged lifecycle before any new workstation install; do not use the primary workstation as the first privileged gate. |
| 2026-07-19 | Private PF traffic never reached the listener on the primary Mac | Root cause proven; scoped high-port smoke passed; packaged qualification pending | The anchor and listener were individually healthy, but the live kernel interface table contained `lo0 (skip)`. That state was not declared in `/etc/pf.conf`; therefore source inspection and anchor listings could not explain why post-arm probes failed. XNU defines `PFI_IFLAG_SKIP`, `DIOCSETIFFLAG`, and `DIOCCLRIFFLAG`. A bounded probe cleared only that bit, used the four-rule `route-to`/`rdr`/`no state`/`reply-to` topology on TCP/18443 -> 19443, recovered the original destination, then restored the exact flag. The production path now records a durable root-owned lease before clearing the bit and restores it before token release. A separate privileged smoke passed with both owned anchors empty afterward, the external sentinel and global rules unchanged, `lo0 (skip)` restored, no token/lease/status residue, and no test listener. Control-D was rejected because it reloads global PF state even though it also changes loopback visibility. | Run the exact branch through script and packaged lifecycle CI. Keep the primary workstation dormant and do not install until the PR merges with all safety gates green. |
| 2026-07-19 | Automatic macOS HTTPS baseline rollback | Implemented locally; disposable packaged qualification pending | A small neutral canary set is resolved through the console user's current system route, then verified with TLS and an HTTP response before PF. After arming, the same console-user helper replays only the exact pre-proven numeric destinations through the installed daemon. One successful post-arm proof is sufficient; no target hostname or address enters public status. Preflight failure leaves PF dormant and retries after a bounded delay. Postflight failure clears only `com.apple/slipstream`, releases only its enable token, and blocks automatic re-arm until an actual wake/network change. If pfctl cleanup fails, the daemon retains the listener and runtime and retries cleanup; force-stop and install rollback refuse to create a redirect-to-dead-listener state. Local execution proved the hidden helper against the user's unchanged current route, where system DNS selected `8.6.112.0` for `example.com`; the probe received HTTP `206`. | Run the exact packaged branch through the disposable Safari/Chrome/PF-sentinel lifecycle. Do not install it on the primary workstation before that required job passes and the reviewed merge commit is requalified. |
| 2026-07-19 | Clean install left every local-bypass service inactive | Fixed in code; packaged qualification pending | Exact-main `0.1.8` installed successfully but reported `dormant` with `local_engine=inactive` when no owned Geph listener existed, so Discord and YouTube received no local bypass. `pf_setup_if_ready()` incorrectly gated the whole private anchor on geo-exit readiness, while the packaged lifecycle smoke hid the defect by rewriting the installed LaunchDaemon with `SLIP_GEPH=0` before expecting `active`. Local PF readiness is now separate from optional Geph readiness. A geo-exit request with no app-owned backend keeps its reviewed route class and tries only the original pre-PF destination; it performs no alternate DNS lookup and never enters Discord/YouTube desync policy. A full-tunnel `utun*` default route still makes Slipstream yield its own anchor, while split/per-app VPN equivalence remains unqualified. | Require clean install and reinstall to become `active` with no Geph account, listener, or test-only environment patch. Keep the workstation uninstalled until the disposable packaged lifecycle passes, then verify Discord and YouTube locally before resuming M4. |
| 2026-07-18 | Fixed ChatGPT retry burst after uninstall | Owned teardown fixed; Smart-DNS HTTP/3 fallback remains external evidence | The old tray stopped owned Geph before the root daemon, and the daemon handled `SIGTERM` with immediate `os._exit`, so accepted TCP streams were cut. In the same incident, user-managed Smart DNS mapped OpenAI names to `87.228.47.204`; macOS recorded a viable HTTP/3 flow timing out after about 180 seconds and Chromium recorded repeated broken QUIC attempts before stable TCP fallback. PF did not intercept QUIC. Uninstall now closes the listener and private anchor first, drains accepted streams under a deadline while Geph stays alive, then removes the exact Geph job. Only that successful user cleanup authorizes the privileged helper to stage and delete the validated app bundle. Root cleanup fails visibly if a verified daemon survives. | Keep the primary workstation uninstalled. Qualify the exact packaged lifecycle on disposable CI, including absent daemon/Geph PIDs, listeners, app bundle, and preserved external DNS/PF state. Do not hide the external fallback by changing DNS or globally blocking UDP/443. |
| 2026-07-20 | Windows exact-route completeness feasibility | v1 frozen; pure capture-only v2 implemented | Read-only system-DNS observation cannot enumerate every concrete hostname sharing an address: policy suffixes cover an unbounded set, applications may use DoH, and Wintun carries packets rather than hostname-bearing accepted streams. Therefore the existing complete-boundary evidence type is useful only as a conservative pure test gate; no honest native issuer can satisfy it as designed. V2 now classifies each already-observed flow from at most five seconds of transport-matched TLS SNI or QUIC Initial evidence and preserves direct passthrough for direct, unknown, ECH, missing, malformed, stale, unsafe, or mismatched observations. It cannot authorize a backend or perform a native effect. | Specify disposable loop, pre-existing-flow activation, bounded removal, crash rollback, external-VPN coexistence, AMD64, and ARM64 proofs. Do not load Wintun or mutate routes until every gate passes. |
| 2026-07-18 | Windows shared-destination conflict admission | Pure v1 gate implemented; native path abandoned | An exact IP route can capture unrelated domains on the same CDN address. A partial resolver cache or absence of a known conflict is insufficient. The pure gate requires opaque complete-boundary evidence for one exact destination and rejects mixed routing policy. Its admission remains non-authorizing. | Preserve the gate and fixtures as a record of the rejected assumption; do not implement a native issuer or route from it. |
| 2026-07-18 | Native Wintun artifact evidence | Implemented and qualified read-only | The native collector hashes bounded non-reparse archive, license, and DLL handles, parses the exact PE machine, and gives `WinVerifyTrust` the same held DLL handle. It performs no UI or network retrieval, extracts the exact certificate organization and SHA-256, requires a trusted timestamp countersigner, and retains the DLL handle in an opaque admission. Windows CI admitted both official AMD64 and ARM64 DLLs and rejected a tampered copy without loading Wintun or creating adapters/routes. | Keep the collector frozen and offline. It does not justify DLL loading or route mutation; any future use depends on a separately reviewed v2 capture contract. |
| 2026-07-18 | Windows packet-route evidence review | Pure host/address binding fixed; v1 frozen | A policy result and a caller-labeled DNS source did not prove that the selected destination came from resolving the policy host; reserved IPv6 such as `::2` could also pass the former denylist. Route requests now consume opaque host/address evidence and conservatively admit only reviewed global-unicast destinations. This still cannot prove every co-tenant on a shared address. | Retain the non-authorizing fixtures. Do not infer backend safety from a partial DNS view. |
| 2026-07-18 | Windows production signing and packet-adapter pivot | Artifact collection retained; exact-route authorization rejected | Do not ship a Slipstream-owned kernel driver. The official signed Wintun package remains the only reviewed packet primitive, but Wintun is L3 rather than an accepted-stream source. Candidate `/32` and `/128` plans cannot authorize local-bypass or geo-exit and cannot mutate default routes or external DNS/proxy/PAC/VPN. | Evaluate only a capture-only v2 boundary with per-flow reclassification and direct fallback. Keep DLL loading, adapter creation, routes, and production composition disabled. |
| 2026-07-18 | Native Windows TCP capture mechanism | Superseded shipping path; frozen research contracts remain | The WFP wire, runtime, and management-session contracts still document a safe connect-redirect lifecycle, but implementing it requires a separately signed Slipstream kernel driver. Do not build or package that driver. | Preserve v1 fixtures without composing them. Continue through the no-own-driver Wintun packet boundary. |
| 2026-07-17 | Python signed-policy activation adapter | Implemented with parity and effect-failure coverage | The daemon's verified candidate apply, health gate, persistence, rejection restore, startup load, and single-slot rollback now execute behind activation contract v1 under one lock. Current and previous policy files are updated as one compensating transaction; corrupt rollback slots, candidate-write failure, and runtime activation failure preserve the prior files and active manifest. Every consumed generation is written to an owner-only activation sidecar before candidate activation, so rejection followed by daemon restart cannot reuse it; successful policy files also retain backward-compatible generation metadata. Persisted signed provenance remains signed even when a legacy bundle contains the exact bundled manifest. A new signed envelope with the already-active canonical SHA-256 is intentionally the frozen v1 content-addressed `no_change` case and is not persisted. The old direct signed apply/save entry points are removed, while the remote URL remains opt-in and no production trust material is present. | Keep the Python adapter and reducer contract frozen under failure injection. Build the first no-network Windows adapter harness against `slipstream-core` before adding any platform networking effects. |
| 2026-07-17 | Cross-language signed policy activation | Implemented in shared Python/Rust contract v1 | The existing daemon temporarily applied a verified candidate, ran a health callback, then restored or persisted it through one imperative path. That path did not give future adapters a shared transition model or explicit stale-event guard. `route-policy-activation-v1.json` now binds trial start and rollback to the expected active SHA-256 and binds health to both the exact candidate SHA-256 and a reducer-issued monotonic trial generation. The generation persists after abort or rejection, so a delayed result cannot commit a later retry of identical policy content. Only one verified signed candidate may be in trial. A completed gate commits only with at least one success and no degraded or blocked checks; every rejection restores the stable active identity. One previous identity is retained per successful commit, rollback consumes it before falling back to bundled policy, and rollback during trial aborts only that candidate. The reducer emits ordered data-only actions and performs no fetch, signature verification, persistence, runtime apply, PF, DNS, proxy, PAC, VPN, or routing work. | Keep activation contract v1 frozen; the Python runtime migration is recorded in the adapter finding above. |
| 2026-07-16 | Cross-language signed policy canonicalization | Implemented in shared Python/Rust contract v1 | The former signature verifier lived only inside `tproxy.py`, so a future adapter could normalize the same manifest but sign different bytes, especially when `source` contained Unicode. `route-policy-bundle-v1.json` now freezes canonical hashes for ASCII, Unicode, quotes, backslashes, and controls, plus Ed25519 envelope success and structured failure vectors. Rust emits the same sorted compact JSON as Python `json.dumps(..., ensure_ascii=True)`, uses strict verification, and keeps v1 isolated. The pinned crypto graph remains compatible with the core's Rust 1.77 floor. The only committed key is an explicit deterministic fixture key. No production trust, fetch, apply, PF, DNS, proxy, PAC, VPN, or routing behavior changed. | Keep bundle contract v1 frozen. Define the pure signed-policy activation/rollback state transition next; runtime storage and transport remain adapter effects. |
| 2026-07-16 | Public status resurrection during daemon shutdown | Fixed with a deterministic concurrent regression | The first packaged lifecycle attempt in CI run `29523214490` cleared the private PF anchor but still observed `/var/run/slipstream.status`. `pf_teardown()` removed the file without coordinating with `network_monitor`; an in-flight `write_status()` could subsequently complete its atomic replace and recreate stale `active` state. Shutdown now sets a one-way event before cleanup and uses the same reentrant lock as status publication. Teardown removes both the final and temporary paths after any in-flight writer completes; later writers return without touching disk. No PF, DNS, proxy, PAC, VPN, or routing behavior changes. | Keep the concurrent regression in the daemon suite and the packaged lifecycle disappearance assertion required. Treat a surviving status file after daemon exit as a lifecycle defect, not proof that routing is still active. |
| 2026-07-16 | Route-policy manifest first-match validation | Implemented in shared Python/Rust contract v1 | The former validator required a Discord/YouTube group entry and the direct-first suffix strings somewhere in `static_routes`, but classification uses the first matching entry. An earlier generic entry could therefore shadow a later correct entry, including a narrower rule such as `updates.discord.com` before `discord.com`; a `geo_exit` entry placed in `static_routes` would also run before the Russian direct guard. The v1 validators now normalize bounded DNS hostnames, reject static-table geo exit and protected geo overlaps, and classify every bundled protected suffix plus every explicitly listed subdomain inside that family through the normalized table to prove its exact route, service group, and strategy. | Keep manifest contract v1 frozen and require every signed-bundle implementation to consume its normalized result. |
| 2026-07-15 | Bounded persistent route-circuit state | Implemented in shared Python/Rust contracts and the production handler | Injecting one persistent `local_engine` state into each address race would be incorrect: two failed strategies inside one request could open the circuit, and unrelated unknown hosts would suppress one another. Persistence therefore sits above the transport race. A full Discord/YouTube local ladder records one outcome; freshly proven Smart DNS and verified owned Geph record separate geo-exit backend outcomes. Owned Geph closes a half-open circuit on the first downstream payload delivered to the client rather than waiting for a long-lived WebSocket relay to end; zero-payload early close still reopens it. Unknown/direct traffic and external Geph stay one-shot. The registry keeps at most 256 non-default states for five idle minutes, uses deterministic LRU eviction, and fails open to the already-selected route if its own state becomes invalid. Eviction only forgets backend suppression. It cannot promote a host, change policy, or move protected local traffic to Geph. Shared vectors cover TTL, LRU, half-open concurrency, backend isolation, success reset, and protected-key rejection; handler contracts prove per-ladder accounting, long-lived half-open recovery, Smart DNS-to-owned-Geph same-route fallback, and unknown-host non-persistence. | Keep reducer and registry contract v1 frozen. Add any new backend or longer suppression window only with a traffic contract proving that it cannot broaden routing or strand transparent traffic. |
| 2026-07-15 | SafariDriver server startup denied on one hosted worker | Fixed; packaged qualification passed | The final docs-SHA run for PR #112 failed before Slipstream, PF, the daemon, tray, or Geph started because `/usr/bin/safaridriver` could not open the fixed `127.0.0.1:19445` server: `Unable to start the server: Operation not permitted`. Two earlier runs of the exact cleanup code passed on the same macOS 14.8.7 runner image, while the denial occurred on a different worker. `safaridriver(1)` defines immediate startup failure when the requested port is occupied or otherwise unavailable. The disposable-CI wrapper now asks the kernel for an available IPv4 loopback port, enables SafariDriver diagnostics, and permits one fresh-port retry only for the explicit server-start `EPERM` or address-in-use messages. Unknown startup failures remain fatal, and no retry can occur after the privileged lifecycle begins. The hardened wrapper then passed the full packaged lifecycle, including all Chrome and Safari stages, tray crash/restart, PF sentinel preservation, and uninstall. | Keep SafariDriver infrastructure failure distinct from routing failure. If the bounded fresh-port attempt also fails, preserve its diagnostics and fail the release gate rather than skipping Safari coverage. |
| 2026-07-15 | Script installer dependency closure after runtime adapter wiring | Fixed after CI caught the omission | The first PR run passed unit tests but its script-mode lifecycle daemon produced no StatusV2 because `_script_runtime_payload()` copied the older local module set and omitted `connection_probe.py` plus its address-race dependencies. Transactional install rolled back safely and left no daemon/PF log evidence. The payload manifest now includes the complete local dependency closure, and preflight tests remove each new module in turn to require failure before any partial install directory is created. The frozen packaged daemon resolves direct imports separately. | Keep script and frozen lifecycle jobs required whenever a new local runtime import is added; do not infer routing failure from a daemon that never reached module import completion. |
| 2026-07-15 | First-payload address race in the transparent handler | Implemented behind a policy-preserving wrapper | `spike/connection_probe.py` adapts the existing per-IP dialers to the owned connection-race I/O layer. Policy, route class, strategy, and backend are fixed before a race begins; a candidate succeeds only after the existing dialer receives first server bytes. The runtime handler now races resolved local addresses per strategy, app-owned Xbox DNS answers, and freshly proven Smart DNS answers. It does not race or reorder strategies, enter the Geph branch, or mutate system DNS. Fake handler tests prove that a stalled first Discord or Smart DNS edge is cancelled when a second edge returns payload, while Geph is forbidden. Cross-request circuit state now lives in the separate backend-outcome registry above, not inside this address adapter. | Keep connection-race contract v1 frozen. Qualify this exact packaged daemon on disposable CI; add daemon IPv6 dialers only in a separate evidence-backed change. |
| 2026-07-15 | Packaged lifecycle Chrome mixed-UID process-group `EPERM` | Fixed; repeated packaged qualification passed | An earlier PR #107 run and the first two packaged runs for PR #109 ended with a bare `[Errno 1] Operation not permitted` after the private anchor became active, while adjacent `main` runs were green. Stage and operation instrumentation reproduced the denial specifically at `killpg(chrome_pgid, SIGTERM)` after the expected DOM had already loaded; spawn, profile ownership, the daemon, and PF were not failing. Delegating the same group signal to the browser UID still failed intermittently. macOS `kill(2)` documents that signaling a process group returns `EPERM` when any member cannot be signaled, and a Chrome session may contain protected OS/XPC members. The harness therefore enumerates the exact PGID, selects only members with the original browser UID, and delegates those exact PIDs to an isolated helper that rechecks every PID's PGID immediately before signaling it. Different-UID members are never passed to the helper. Missing/reused PIDs are benign; permission denial and every other inspection/helper failure remain fatal. No retry or `EPERM` suppression was added. The exact code revision passed the full packaged lifecycle twice consecutively, including all four Chrome and Safari stages per run, tray crash/restart, PF sentinel preservation, and uninstall. | Preserve exact PID/PGID/UID checks; never replace this with broad process matching or alter routing/PF in response to a browser-cleanup denial. |
| 2026-07-15 | Safari cleanup identity after WebDriver session deletion | Fixed; repeated packaged qualification passed | A post-merge packaged run reached `before-tray-start:safari`, loaded the expected page, deleted its isolated WebDriver session, and then observed the exact Safari PID as `identity=(501, '(Safari)')`. macOS `ps` renders a zombie command in parentheses, so executable-path matching correctly rejected it as unowned but cleanup incorrectly treated the already-exited process as live. Safari inspection now reads UID, process state, and command together. Only a `Z*` state with the expected browser UID is considered stopped without a signal; live unexpected commands, different UIDs, and malformed identities remain fatal. The exact code revision passed the full packaged lifecycle twice, including Safari before tray start and after tray crash/restart. | Keep exact PID/UID/executable checks for live Safari. Never signal a zombie or relax identity matching based on a parenthesized command alone. |
| 2026-07-14 | Address racing and scoped circuit breaking | Scripted cross-language adapters implemented; Python loopback adapter added 2026-07-15 | A resolver result is an ordered set of expiring candidates, not one address. The planner interleaves the preferred and alternate families, bounds concurrent attempts under one deadline, and deterministically cancels losers. The new connection-race state machine gates a route circuit before resolver work, emits only resolver/start/cancel/wake commands, records one result for the whole logical request, and ignores late adapter completions. A deadline wake defers one deterministic turn when an attempt is still running, so an exact-deadline completion wins even if the timer was dequeued first; success after the deadline is rejected. Python and Rust execute the same fake resolver/socket vectors for stalls, resets, family fallback, deadlines, route isolation, half-open recovery, and Discord's no-Geph invariant. No reducer or scripted adapter performs network I/O or changes routing policy, PF, DNS, proxy, PAC, or VPN state. | Keep contract v1 frozen and define any production call site as a separate reviewed change. Never make a circuit opening imply Geph fallback. |
| 2026-07-14 | File-descriptor exhaustion and incomplete uninstall | Relay/FD fixes retained; uninstall ordering revised 2026-07-18 | The daemon log contained 2,115 `Too many open files` entries after roughly 8.5 hours, preceded by half-open relay tasks and repeated geo-exit closes. Direct, Telegram, Smart DNS, and Geph branches did not share the generic relay's first-completion lifecycle; failed async dials and restarted embedded Telegram loops also had incomplete cleanup. Once `accept()` reached `EMFILE`, the listener and private PF redirect remained present although the daemon could no longer serve traffic. All backends now use one bounded relay lifecycle, every opened async writer is closed and awaited on failure, replaced Telegram loops close their selector, and FD pressure releases an emergency reserve then pauses only `com.apple/slipstream` until the low watermark. The earlier user-Geph-first uninstall order was later proven disruptive and is superseded by the 2026-07-18 drain finding above. User DNS remained unchanged throughout diagnosis and cleanup. | Keep the FD and relay regressions. The disposable packaged soak must also prove the revised daemon-first quiesce/drain order and complete process/app removal. |
| 2026-07-13 | Real Safari restart qualification | Implemented; disposable CI required | The macOS runner includes matching Safari and SafariDriver builds. A guarded wrapper enables WebDriver only on disposable CI, starts the exact system driver as the original user on IPv4 loopback, and passes that endpoint explicitly to the privileged lifecycle harness. The WebDriver control connection is direct localhost and cannot inherit proxy settings. Every stage requires no pre-existing Safari process, creates a new isolated automation session, verifies the resulting browser PID by exact UID and executable path, requires the expected HTTPS page source over `h2` or `http/1.1`, deletes the session even after failure, and signals only that verified PID if Safari remains alive. HTTP/3 is rejected as insufficient TCP/PF evidence instead of being blocked. Normal Safari data and external DNS/proxy/PAC/VPN remain untouched. | Keep SafariDriver startup failure distinct from routing failure; add physical default-route/lid transitions and account-backed owned Geph on a disposable Mac. |
| 2026-07-13 | Real Chrome restart qualification | Implemented; disposable CI required | Start the runner's exact Google Chrome binary as the original user with exact UID/primary GID and explicitly empty supplementary groups, with a new `0700` profile for each request before tray start and after tray crash/restart. Disable proxy use, background traffic, and QUIC only for that process so a successful DOM load proves a fresh browser TCP/443 path without changing system DNS/proxy/PAC/VPN or a real profile. Hosted macOS runners can emit the valid DOM and then keep helpers alive after repeated `com.apple.backupd.sandbox.xpc` errors, so the harness accepts only the expected page marker and then terminates its dedicated Chrome process group instead of waiting for unrelated runner XPC cleanup. | The UID-owned profiles and basic password storage need no extra groups; this avoids macOS’s 16-entry `setgroups` limit without inheriting root groups. Keep the exact executable and owned process-group cleanup mandatory in CI; add physical route/lid transitions and account-backed owned Geph on a disposable Mac. |
| 2026-07-13 | Packaged tray-crash independence | Disposable CI implemented | Run the real packaged tray as the original user, kill only an exact UID/path-owned PID, and prove that fresh non-root HTTPS clients plus the same daemon/PF lifecycle survive tray crash and restart. Do not forward proxy or CI-secret environment into either child process. | Keep Chrome and Safari process qualification in this gate; add physical route/lid transitions and account-backed owned Geph on a disposable Mac. |
| 2026-07-13 | Installed wake/network lifecycle soak | Implemented; disposable CI required | The existing monitor already recovered from a cadence gap and default-interface change, but installed qualification only covered daemon restart. Script and packaged-daemon jobs now run two exact-PID cycles: an uncatchable process suspension crosses a CI-only six-second wake threshold through the production cadence detector (the production default remains 30 seconds), and a bounded diagnostic signal queues the same network-change helper used by interface detection. Every cycle requires a fresh StatusV2 recovery count, the original daemon PID, an active private anchor, and an unchanged sibling anchor, PF state, and live connection. The signal handler itself performs no PF or network work. | Keep workstation installation prohibited. Add physical default-route/lid-close and account-backed Geph soak on a sacrificial user session. |
| 2026-07-13 | Transparent lifecycle recurrence and respawning processes | Fixed in this PR; workstation install prohibited | ChatGPT/Codex recovered only after the root job was absent and disabled, the private anchor and token were gone, and no owned daemon or Geph process remained; user DNS was unchanged. `KeepAlive` explained process respawn, while the old installer could report success without verifying status/listener/PF and could leave a half-installed job. Installation is now transactional, failure disables and removes only owned state, startup/watchdog honor absent or disabled launchd state, missing status falls back to exact listener-PID ownership checks, and tray uninstall can use its bundled daemon when `/usr/local/slipstream` was already deleted. | Run packaged install/failure/reinstall/uninstall and PF-sentinel qualification on disposable CI only. Do not install or re-arm this branch on the primary workstation before that gate passes. |
| 2026-07-13 | False generic auto-Geph promotion | Fixed in this PR | `www.google.com` was recorded as a seven-day `geo_exit` after repeated local stalls and a successful Geph payload probe. That observation cannot distinguish IP geo-restriction from an incorrect local strategy, transient edge issue, or normal browser behavior. Generic stalls retain only the bounded exact-host Xbox DNS local retry; they never select or persist Geph. Legacy learned entries are discarded on daemon start. | Keep foreign-exit routes explicit and reviewed; treat a successful Geph payload only as tunnel health evidence. |
| 2026-07-13 | Google and Spotify direct-first local fallback | Fixed in this PR | Runtime strategy cache showed Spotify endpoints using cached `split64+fake` even though the service works natively. `google.com`, `spotify.com`, `spotifycdn.com`, and `scdn.co` now always try direct/plain TLS first, then may use only bounded local desync; Geph is excluded and a signed policy cannot silently omit those protected suffixes. YouTube/googlevideo remains independently local-bypass/fake-only. | Add another direct-first family only from observed native-success evidence; do not turn this into a broad allowlist. |
| 2026-07-13 | OpenAI billing synthetic canary | Fixed in this PR | `billing.openai.com` repeatedly closed a Geph SOCKS connection while `chatgpt.com`, `claude.ai`, and Steam Store passed through the same owned tunnel. The billing probe exercised an edge-specific anti-abuse/exit behavior rather than a dependable primary user flow, so it could falsely turn the whole geo-exit route into `Needs attention`. Billing stays geo-exit when a browser actually uses it, but is removed from canonical health canaries. | Keep health transitions tied to primary end-to-end flows; add a new secondary endpoint only with evidence that its synthetic probe predicts a real user-visible failure. |
| 2026-07-12 | Smart DNS capability path and Telegram proxy semantics | Backend ordering retained; PF pause superseded 2026-07-19 | A user-managed Xbox DNS route is eligible only after a fresh local payload proof, then may be the first geo backend with Geph fallback when owned Geph is ready. The earlier whole-anchor pause is no longer used when those optional backends are absent: the exact pre-PF destination gets a bounded plain probe while local bypass remains active. Raw Telegram DC passthrough is only non-interference; a network that blocks direct MTProto needs the bundled local proxy. | Keep Smart DNS proof and runtime fallback scoped to OpenAI/Anthropic; do not promote Telegram raw DC to a user-facing success state. |
| 2026-07-12 | Deterministic data-plane traffic contracts | Implemented | Routing regressions must cross the real `_handle_impl` with deterministic TLS, DNS, and upstream fixtures. Each named journey asserts its required backend, forbidden backend, and delivered response payload, so a passing isolated canary cannot hide a wrong decision or relay branch. | Add a contract before changing routing for any new incident class; keep PF/lifecycle and live endpoint qualification separate. |
| 2026-07-12 | Stale PF token after false daemon recovery | Fixed in this PR | The old StatusV2 reader could label a fresh V2 snapshot `off`, then recovery cleared the private anchor and released its PF token immediately after daemon boot. The daemon still held that token only in memory, so re-arm attempts stopped after a failed release and repeated `pf anchor vanished` every five seconds. When the token file is absent and PF is definitively disabled, clear only that stale memory reference and acquire a fresh private token. | Preserve the stale-token and enabled-PF fail-closed regression tests. |
| 2026-07-12 | Discord local-bypass canary false negative | Fixed in this PR | The local canary preflight used `build_fake_clienthello()`, an intentionally minimal TLS 1.2 `AES128-SHA` offer. `updates.discord.com` rejects that offer with a handshake-failure alert even while modern browser/curl traffic succeeds, so four Discord endpoint checks could falsely degrade the whole local-bypass route. The canary now starts directly with its existing modern `ssl.MemoryBIO` payload probe, applying the same local fake/desync to that real first flight; its bounded payload budget is eight seconds because the Discord gateway API consistently responded in about 5.18 seconds on the affected network. This never changes route class or uses Geph. | Preserve the no-synthetic-preflight regression; validate a packaged canary run with Discord and YouTube remaining local only. |
| 2026-07-12 | Partial local stream stall after clean client EOF | Fixed; preview and live-verified | A local TLS route can return an initial payload above the former 8 KiB success threshold and then stop. On the affected network, `crystalidea.com` returned HTTP 200 with 16,366 of 21,726 bytes before a 25 s client timeout. The clean-EOF reducer was correct but unreachable: `_handle_impl` used `asyncio.gather`, so after the client timed out it waited forever for a stalled server-to-client `splice`, never recording the exact-host outcome. The generic non-geo local relay now records which direction completed first and cancels the useless peer task; only two client-first EOFs after at least 15 s without downstream progress for the same unknown host in five minutes demote the exact strategy. The next retry makes an app-owned RFC 8484 Xbox DNS query and tries its answer locally with plain TLS. The current resolver and Xbox DNS both returned `173.230.144.164` for this host, so DNS is an exact local attempt, not a promise of an alternate edge. Preview.14 passed packaged lifecycle qualification; three subsequent installed-daemon requests retrieved the complete `crystalidea.com` payload (HTTP 200, 21,726 bytes) in about one second each. Server-first completion clears pending evidence. This path never selects or learns Geph. | Preserve the relay-direction, repeated-EOF, and protected-host regression tests; observe a future genuine partial stall before changing thresholds. |
| 2026-07-11 | Sidecar-only diagnostics | Fixed in this PR | A root daemon can be removed while the independent user Geph LaunchAgent remains. The user job does not by itself prove active transparent routing, but the previous diagnostic snapshot hid the distinction. | Preserve the bounded `summary.geph_lifecycle` signal; do not infer PF without privileged evidence. |
| 2026-07-14 | User Geph lifecycle teardown | Revised in this PR | Removing the root daemon manually leaves the independent user LaunchAgent alive by design. Confirmed uninstall must therefore stop and remove only the verified user-owned Geph state before the root prompt, then remove the exact validated app bundle after the tray exits. A root failure leaves the app available for retry but cannot leave bundled Geph running. | Preserve exact label/PID/executable/config/listener checks and packaged uninstall coverage; never replace them with broad process matching. |
| 2026-07-11 | Geo-exit early payload close | Original whole-anchor recovery superseded 2026-07-19 | Logs showed `chatgpt.com` returning `remote closed without response` after a successful Geph SOCKS connect. The original fix paused the private PF anchor for a native retry. Current behavior instead cools only Geph so Discord/YouTube local bypass remains available; because the consumed stream cannot be replayed, its next client retry may use the exact pre-PF system destination. | Keep the zero-byte early-close and system-destination regressions in the real handler contracts. |
| 2026-07-11 | Geph exit catalog fallback | Fixed | A cold tray launch could expose a hardcoded country-only menu before Geph's live city catalog or cache became available. The cache subsequently contained the correct city entries, but the temporary choices were misleading. | Keep the explicit unavailable state until cache/live data exists; the background refresh replaces it automatically. |
| 2026-07-11 | LaunchAgent ownership record rendering | Fixed in 0.1.6 follow-up | A literal patch marker in the generated shell continuation shifted printf arguments, leaving geph-owned.json invalid although launchd ran. The daemon correctly treats invalid ownership as unowned; it must never guess. | Regression-test the generated ownership write line and requalify a packaged app after launcher-template changes. |
| 2026-07-11 | Packaged-app installed lifecycle | Disposable CI passed | Build the real arm64 Tauri `.app`, install its embedded frozen daemon, and run cold install, same-artifact reinstall, active restart, and uninstall while preserving a non-root sentinel connection, its PF state, the sibling anchor, and the global PF snapshot. Upload only the qualified `.app`. Do not use `v0.1.4` as a rollback fixture because it predates the private-anchor safety fixes. | Make the first safety-qualified release the baseline for a later cross-version update/rollback gate. |
| 2026-07-11 | Live private anchor misread as legacy global PF | Global reload removed 2026-07-16; qualification pending | A forced restart can leave the owned child anchor populated for the next daemon. The former migration treated an exact-looking root listing as ownership evidence and could run `pfctl -f /etc/pf.conf`, replacing unrelated PF state. Root listings cannot prove ownership, so legacy-signature detection is now read-only. A conflict disables only the owned launchd label, clears only the private anchor/token, reports the condition, and exits. Its terminal status survives the live-status TTL in both daemon CLI and tray readers. | Keep the source-level no-global-PF contract and long-lived sentinel restart checks; require the full packaged lifecycle gate before merge. |
| 2026-07-11 | Script-mode installed lifecycle | Disposable CI passed | The dev installer omitted `primes.py`, so a source-installed LaunchDaemon could crash-loop before reaching routing. Copy the complete local Python payload, remove status/TGWS runtime artifacts on uninstall, and qualify cold install, reinstall, active restart, uninstall, sentinel rules, and a long-lived sentinel PF state on a disposable runner only. | Keep this destructive lifecycle smoke restricted to disposable CI. |
| 2026-07-11 | Anchor-scoped `pfctl -F all` | Fixed; disposable privileged smoke passed | macOS documents `-F all` as including the shared state table. An anchor argument scopes rulesets, but it does not make a global state flush acceptable. Flush only `rules` and `nat` in `com.apple/slipstream`; forbid `all` and `states` in daemon recovery, tray recovery, tests, and operator docs. | Keep the disposable sentinel smoke as a required CI gate; extend release qualification to installed restart/uninstall. |
| 2026-07-11 | OpenAI/Codex reconnect incident | Geph-up guard retained; PF dependency superseded 2026-07-19 | Cold-start Geph hysteresis reported `up` after a failed first probe while `_geph_port` was still `None`; PF had already captured all TCP/443, so `chatgpt.com`, `chat.openai.com`, and `ws.chatgpt.com` entered the geo-exit fail-close branch repeatedly. A verified port remains mandatory before reporting Geph `up`, but local PF arm no longer depends on Geph. Runtime failure cools only the verified owned backend and tray polling still cannot restart a live process from endpoint failures. | Keep the regression fixtures and CI sentinel; require packaged clean install to activate local routing without a Geph listener. |
| 2026-07-11 | Geo-exit payload probe shadowing | Fixed in M1 integration | The general canary `_geph_payload_probe` silently overwrote the bounded auto-geo confirmation probe of the same name. Use `_auto_geph_payload_probe` for temporary route learning and keep the general probe for health canaries. | Keep the targeted source-level duplicate-definition guard. |
| 2026-07-10 | Unified runtime recovery reducer | Implemented | Normalize local, geo-exit, and unknown-host evidence as `ConnectionOutcome`; a pure reducer may invalidate only the relevant strategy, re-sweep an exact local host, restart only verified owned Geph, recheck, or warn about external state. | Move owned Geph lifecycle into a user LaunchAgent and expose a privacy-bounded action summary in `StatusV2`. |
| 2026-07-10 | Competing transparent PF interceptors | Fixed and live-verified | An active HTTPS `rdr`/`route-to` before `com.apple/*` receives real app traffic first. Detect nested anchors, pause without mutation, and auto-rearm when clear instead of trusting internal canaries. | Keep a two-interceptor integration fixture and surface the exact paused reason. |
| 2026-07-10 | Global PF ruleset ownership | Fixed and live-verified | Slipstream now loads only `com.apple/slipstream` below the existing `com.apple/*` anchor point; global reload/disable is forbidden during normal lifecycle and recovery. | Keep the privileged sentinel cycle in release qualification. |
| 2026-07-10 | PF reference ownership | Fixed and live-verified | Store the token returned by `pfctl -E` in a root-only runtime file and release it with `pfctl -X`; never infer that Slipstream owns global PF state. | Preserve restart/uninstall/reinstall coverage. |
| 2026-07-10 | Bundled Geph listener ownership | Fixed and live-verified | PID, exact executable, config path, and `:9954` listener must match the private ownership record; unknown listeners fail closed immediately. | Preserve the unknown-listener integration gate. |
| 2026-07-10 | External Geph coexistence | Fixed and live-verified | `:9909` is detected for diagnostics only and is never adopted or stopped without explicit port opt-in. | Preserve this constraint when Geph moves to a user LaunchAgent. |
| 2026-07-10 | Geph secret permissions | Fixed and live-verified | Config directory is `0700`; secret-bearing files and runtime ownership state are atomically written as `0600`, including migration of existing files. | Move the account secret to Keychain in a later hardening PR. |
| 2026-07-10 | PyInstaller spec working directory | Fixed in M0 | Resolve daemon, policy keys, and vendored Telegram proxy from `SPECPATH`; invoking PyInstaller from the repo root must not silently omit `proxy.*`. | Keep the path-stability assertion and frozen Telegram readiness smoke test. |
| 2026-07-18 | Codebase graph MCP transport | Workaround active; repeated during Wintun collector work | Fresh-clone indexing and the later project-list request both returned `Transport closed`; discovery used the audited source plus narrow searches rather than assuming the graph was current. | Repair or restart the MCP transport before relying on graph freshness; keep the documented narrow-search fallback. |
| 2026-07-08 | SonicDPI target identity | Reference only | Copy the principle of verified host/IP identity, not raw packet interception. | Use this when designing any future UDP/QUIC handling. |
| 2026-07-08 | Discord domain family | Partially adopted | Keep Discord on local bypass and cover the broad brand family. | Add only evidence-backed host expansions. |
| 2026-07-08 | Discord voice UDP | Future platform work | Full UDP handling needs packet-level filtering, not broad pf redirects. | Revisit under Network Extension or platform adapter work. |
| 2026-07-08 | SonicDPI adaptive probing | Partially adopted | Strategy health is scored from real endpoint outcomes, not exposed as a manual picker. | Observe real logs and tune score weights only from evidence. |
| 2026-07-08 | SonicDPI forged RST detection | Future platform work | TTL-baseline RST filtering is useful only with inbound packet visibility. | Revisit with Network Extension, WinDivert, or another packet adapter. |
| 2026-07-08 | SonicDPI passive DNS cache | Future platform work | DNS-observed IP binding is the right way to classify hidden-SNI/QUIC targets without global guesses. | Use for future packet adapters; add read-only DNS diagnostics first. |
| 2026-07-08 | SonicDPI MSS clamp | Future platform work | MSS clamp can help Cloudflare-fronted Discord mid-stream resets, but only with SYN visibility and tight target gating. | Revisit under packet adapters; never clamp broadly. |
| 2026-07-08 | SonicDPI macOS Network Extension | Future platform work | Full UDP/voice handling on macOS belongs in a System Extension path, not the current pf/TCP layer. | Keep routing core adapter-independent. |
| 2026-07-08 | Read-only DNS diagnostics | Implemented | Status now records active resolvers and cached sentinel resolution checks for null/private/poison-stub answers. | Keep it diagnostic-only; do not mutate DNS. |
| 2026-07-08 | Unblock-Pro connectivity probes | Adopted where safe | Use real Gateway WebSocket-style probing for Discord readiness. | Keep canaries autonomous and non-mutating. |
| 2026-07-08 | Unblock-Pro endpoint gates | Partially adopted | A route is healthy only when both UI shell and delivery endpoints work. | Keep expanding canary coverage by evidence-backed service class. |
| 2026-07-08 | Slipstream canary check details | Implemented | Group health must not let a passing sibling endpoint hide a failing gateway/CDN/video check. | Use `canaries.checks` in diagnostics; keep tray summary compact. |
| 2026-07-08 | Unblock-Pro Flowseal bundle policy | Backlog | Pinned upstream strategy bundles are useful only with checksums/signatures and regression fixtures. | Consider signed remote policy updates, not raw script sync. |
| 2026-07-08 | Unblock-Pro exclusion lists | Reference only | Broad bypass tools need negative lists to avoid breaking banks, games, and local services. | Use as a reminder for direct-passthrough tests; do not copy wholesale. |
| 2026-07-08 | Unblock-Pro GitHub mirrors | Backlog | App-owned downloads may try mirror URLs only with integrity validation. | Consider for updater/binary fetch reliability. |
| 2026-07-08 | Unblock-Pro DNS/hosts/proxy mutations | Rejected | Do not mutate `/etc/hosts`, system DNS, system proxy, PAC, or external VPN configuration. | Detect and warn only. |
| 2026-07-08 | Unblock-Pro global UDP block | Rejected | Do not block UDP/443 or Discord voice ranges globally. | Keep QUIC/UDP handling scoped to verified host/IP evidence. |
| 2026-07-08 | Install hygiene ideas | Adopted where safe | Safe-copy and binary-format validation are useful for daemon install reliability. | Keep monitoring real reinstall logs for locked-file edge cases. |
| 2026-07-08 | `xbox-dns.ru` external DNS | Active | User-managed resolver settings remain external state that Slipstream never enables or rewrites. Separately, the daemon may make a direct, verified DoH query for one failed generic hostname. | Keep the direct backend exact-host, local-only, and independent from system resolver settings. |
| 2026-07-09 | Darkware Zapret UI | Reference only | Borrow the compact MenuBarExtra-style status layout, not its manual strategy workflow. | Redesign tray diagnostics as short status rows with details behind a button. |
| 2026-07-09 | Darkware Zapret system mutations | Rejected | Do not copy system SOCKS proxy toggles or broad sudoers `NOPASSWD` service control. | Keep Slipstream-owned state scoped to its daemon, pf rules, and status files. |
| 2026-07-09 | Darkware Zapret bruteforce probe | Backlog | Headless re-sweep can borrow the temporary-proxy probing idea without exposing a picker. | Consider only for autonomous local-bypass recovery. |
| 2026-07-09 | Context Mode | Agent tooling | Installed for Codex session context hygiene; not a Slipstream runtime dependency. | Keep out of project code and docs except this research note. |
| 2026-07-09 | Superpowers | Agent tooling | Installed as a general Codex workflow aid; not a Slipstream runtime dependency. | Use opportunistically after session reload exposes its skills. |
| 2026-07-12 | Graphify | Agent tooling | Audited and installed as a local AST graph CLI. Use its explicit user-local binary for scoped symbol explanations; do not run its Codex installer because it appends a broad `PreToolUse` hook to `AGENTS.md`/`.codex/hooks.json`. Existing codebase-memory MCP remains the primary code-discovery tool. | Reuse only for exact-symbol graphs when it adds signal; do not make it a runtime dependency or mutate repository agent hooks. |
| 2026-07-09 | ECC | Not installed | Current Codex plugin path is broad and upstream-doc-fragile for this repo. | Revisit only for a focused workflow need. |
| 2026-07-09 | Ruflo | Not installed | Too much global agent harness behavior for current Slipstream work. | Mine health-check and ADR ideas only. |
| 2026-07-09 | Steam Store web | Adopted narrowly | Route Steam Store web hosts through geo-exit; keep Steam CM/game/download paths out until separately proven. | Watch real Steam logs before widening host coverage. |
| 2026-07-09 | Runtime local-bypass recheck | Implemented | Full local-bypass runtime strategy failure clears only that route group's strategy cache and force-schedules canary recheck. | Keep observing real failures before changing thresholds. |
| 2026-07-09 | Explicit route policy tables | Implemented | Static direct, local-bypass, geo-exit, and attempt-limit policy now lives in inspectable tables instead of a hand-written route-policy branch chain. | Use this shape for signed policy updates and OS adapters. |
| 2026-07-09 | Policy metadata in diagnostics | Implemented | Daemon status and copied diagnostics expose bundled policy version, source, hash, domain counts, and attempt limits. | Use this as the base for signed remote policy verification. |
| 2026-07-09 | Signed policy bundle validator | Implemented | Future policy bundles must pass manifest validation and Ed25519 signature verification; Discord/YouTube are protected from geo-exit policy. | Add remote fetch/apply only after key management and rollback rules are explicit. |
| 2026-07-09 | Policy apply path | Implemented | A verified manifest can be activated in memory and reflected in route lookup/status; default runtime remains bundled until explicit apply. | Add persistence/rollback before any remote fetch is enabled. |
| 2026-07-09 | Policy persistence and rollback | Implemented | Verified policy bundles can be saved under Slipstream-owned state, loaded on daemon start, and rolled back to the previous bundle or bundled policy. | Add remote fetch only after signing keys and post-apply health gates are explicit. |
| 2026-07-09 | Remote policy health gate | Implemented | Remote policy helper is disabled by default, requires HTTPS, trusted Ed25519 keys, and a passing health gate before persisting an update. | Add a scheduler only after cadence, backoff, and production key distribution are explicit. |
| 2026-07-09 | Remote policy scheduler | Implemented | Remote policy fetch is explicit opt-in via `SLIP_ROUTE_POLICY_URL`, uses retry backoff, skips while canaries run, and only persists after the health gate passes. | Define production signing-key distribution and release-channel hosting before enabling for users. |
| 2026-07-09 | Signed policy release tooling | Implemented | `scripts/make_route_policy_bundle.py` generates Ed25519 keypairs, builds and verifies signed policy bundles, signs the bundled manifest directly, writes trusted public-key maps, and includes verifier-checked hashes. | Create real production keys outside git and host the release channel before user enablement. |
| 2026-07-09 | Bundled policy key distribution | Implemented | The daemon loads trusted policy keys from embedded constants, an optional bundled `route-policy-keys.json`, and a root-owned state override; PyInstaller includes the bundled key map only when release tooling provides it. | Generate and protect real production keys outside git before hosting policies. |
| 2026-07-09 | Remote policy channel index | Implemented | `SLIP_ROUTE_POLICY_URL` may point to a stable HTTPS channel index with bundle URL and sha256; the daemon verifies the bundle digest before signature and health-gate checks. | Host this only after real production keys and rollback notes exist. |
| 2026-07-09 | Release policy channel packaging | Implemented | `build-app.yml` now requires production policy key secrets, embeds the public key map in the daemon bundle, signs the bundled policy, verifies it, and publishes `route-policy.json` plus `route-policy-latest.json` release assets. | Configure the real GitHub secrets and publish a release before user enablement. |
| 2026-07-09 | Release artifact preflight | Implemented | `scripts/verify_release_artifacts.py` checks the release dir before publishing: updater appcast URL/signature, signed route-policy bundle, trusted keys, channel URL, and channel hash must agree. | Keep adding release artifact checks when new published files become update-critical. |
| 2026-07-09 | Discord CDN throughput canary | Implemented | Discord CDN local-bypass canary now uses a scoped GET payload threshold, while warning before degrading and leaving YouTube/QUIC/global UDP untouched. | Add throughput thresholds only for endpoints with predictable small payloads. |
| 2026-07-09 | Geo-exit endpoint gates | Implemented | Repeated failure of important secondary geo-exit endpoints, such as OpenAI billing, can degrade the group after a grace threshold instead of being hidden by a passing core endpoint. | Keep adding endpoint gates only where user-visible workflows are proven to fail independently. |
| 2026-07-09 | GitHub developer endpoints | Implemented | GitHub HTTPS/Git endpoints are direct-passthrough and plain-only; generic desync can break longer smart-HTTP transfers even when short API calls succeed. | Use direct-passthrough for similar developer/download endpoints only with evidence, not as a broad allowlist. |
| 2026-07-09 | Steam Store payload canary | Implemented | Steam Store geo-exit health now requires a real HTTPS GET payload through Geph, not just SOCKS CONNECT or TLS first bytes. | Add payload probes for other geo-exit flows only when TLS success can hide a user-visible stalled page. |
| 2026-07-09 | Lid-close wake recovery | Revised 2026-07-11 | Adrafinil keeps idle sleep away but does not prevent macOS lid-close SleepService/DarkWake cycles. Repeated post-wake failures remain diagnostic evidence; tray polling must not restart a live Geph process because it can tear down streaming sessions. | Move lifecycle ownership into the daemon before adding coordinated restart of a live backend. |
| 2026-07-09 | Stale proxy exceptions | Implemented | External proxy tools can leave disabled `ExceptionsList` entries after proxy autoconfigure is turned off; Slipstream reports them in status without treating the proxy as active or mutating settings. | Use diagnostics to explain stale browser/network behavior; do not auto-delete user-owned proxy state. |
| 2026-07-09 | Runtime re-arm visibility | Implemented | Daemon status now records the last wake/network re-arm reason, interface, gap, count, and age so sleep-related recovery is visible without reading logs first. | Keep using logs for full `pmset` correlation; status is a compact runtime snapshot. |
| 2026-07-10 | Auto geo-exit stale learned hosts | Superseded 2026-07-13 | The old runtime reset avoided some bad learned routes, but the learning premise was still unsound: a working Geph payload does not prove geo-restriction. | Unknown hosts no longer learn Geo-exit; retain only exact local recovery. |
| 2026-07-10 | Wake canary recovery rerun | Implemented | Forced canary triggers that arrive during an in-flight wake check are queued for a short rerun instead of being dropped by the force cooldown. | Keep wake recovery event-driven; do not lengthen normal canary cadence. |
| 2026-07-10 | Exact-host local-bypass re-sweep | Implemented | A real Discord/YouTube runtime miss starts a deduplicated background strategy sweep for that exact host and clears its negative cache only after a fake/desync strategy succeeds. | Tune cooldowns only from observed runtime evidence. |
| 2026-07-10 | Geph-down log semantics | Superseded 2026-07-11 | A proxied geo-exit attempt still never falls through local desync, but persistent fail-close under an active global redirect was unsafe. Backend loss now pauses only the private PF anchor and leaves native networking in control. | Keep runtime messages aligned with dormant/active PF state. |

## Automatic Local Browser Signal (2026-08-12)

The installed-product requirement is `install Slipstream -> sites work`,
including rendered regional denial, incomplete top-level responses, and a
pre-document navigation that remains pending after valid TLS records. Manual
Developer Mode, a separate extension install, a publisher account, and a cloud
browser are not acceptable production prerequisites. The normal transport path
must remain browser-free; a heavier worker may run only behind bounded concrete
failure evidence.

Official Chrome distribution boundaries:

- Chrome documents only Chrome Web Store distribution or self-hosting in a
  managed environment. Windows and macOS allow self-hosted extensions only
  through enterprise policy:
  <https://developer.chrome.com/docs/extensions/how-to/distribute>.
- The macOS external-extension preference file may associate an installed app
  with an extension, but its update URL must point to the Chrome Web Store and
  the user must still enable the extension. Local CRX installation on macOS has
  been rejected since Chrome 44:
  <https://developer.chrome.com/docs/extensions/how-to/distribute/install-extensions>.
- `ExtensionInstallForcelist` installs silently, but an extension outside the
  store is admitted on macOS only when Chrome is managed by MDM, joined through
  MCX/domain management, or enrolled in Chrome Enterprise Core:
  <https://chromeenterprise.google/policies/extension-install-forcelist/>.
- Unified Headless Chrome uses the normal Chrome implementation and supports
  extensions during automation. It is a valid local qualification candidate,
  not automatic authority over a separate user tab:
  <https://developer.chrome.com/docs/chromium/headless> and
  <https://developer.chrome.com/blog/tools-from-chrome-for-frictionless-testing>.

Adjacent browser projects do not remove that ownership boundary. Crawlee is a
crawling framework with queues, sessions, proxy rotation, and Playwright or
Puppeteer integration (<https://github.com/apify/crawlee>).
`microlinkhq/browserless` is a Puppeteer wrapper around isolated headless
contexts (<https://github.com/microlinkhq/browserless>). CloakBrowser supplies a
separately downloaded fingerprint-modified Chromium binary aimed at anti-bot
automation (<https://github.com/CloakHQ/CloakBrowser>).
`puppeteer-real-browser` targets anti-bot/headful automation and its README says
it no longer receives updates
(<https://github.com/ZFC-Digital/puppeteer-real-browser>). None observes or
reloads an already-running user tab merely by being launched locally.

PR #324 implements the immediate experiment without runtime composition. The
ordinary macOS Chrome for Testing gate now launches the exact-origin companion
through LaunchServices in unified-headless mode, keeps the Chrome sandbox and
avoids a visible browser window, uses an owner-private fresh profile, and
requires the existing native-message and styled-resource callbacks. It records
launch-to-worker latency,
launch-to-semantic latency, and sampled aggregate RSS for the exact owned Chrome
process family. The fail-closed budgets are 15 seconds, 25 seconds, and 768 MiB
of de-duplicated physical footprint. Aggregate RSS remains diagnostic because
shared mappings appear in each process's RSS. Local unit and daemon suites
pass; successful real-browser evidence is recorded below.

The first two CI attempts (`31532156159` job `93914552229` and `31532531700`
job `93915774541`) also established a macOS constraint: direct binary launch
both outside and nominally inside the Aqua session starts the parent process,
but sandboxed helpers cannot look up Chrome's per-process Mach rendezvous
service (`bootstrap_look_up ... Permission denied`). The worker therefore
remains absent. The harness now uses LaunchServices for the macOS application
bootstrap context while still passing `--headless`; this keeps the sandbox and
does not create a visible browser window. The later successful run below
validates that boundary.

The third attempt (`31532847620`, job `93916800053`) passed the actual browser
path: extension worker readiness, native messaging, the real incomplete-frame
`webRequest` event, one reload, and styled-page completion. The sole failure was
the initial memory metric: summing per-process RSS produced 1,142,496 KiB and
crossed the 768 MiB budget, but that sum counts shared mappings once per Chrome
process. The corrected measurement uses Apple's multi-process `footprint`
total, which de-duplicates shared objects, and keeps the RSS sum only as a
diagnostic. The 768 MiB gate is unchanged and now applies to physical
footprint.

Run `31533358388`, job `93918488548`, passed on Chrome for Testing 151 with the
corrected metric. Worker readiness was 5,476 ms, the real incomplete-frame
event crossed the native boundary, one reload completed the styled page in
6,495 ms, and the de-duplicated physical footprint was 374,369 KiB against the
786,432 KiB budget. Aggregate RSS was 1,234,672 KiB across four samples,
confirming why it remains diagnostic rather than the physical-memory gate.
System network state was not mutated.

Two PR #328 jobs later resolved `stable` to Chrome for Testing
`151.0.7922.138` rather than the proven `151.0.7922.77`. Both unchanged legacy
extension runs failed because the exact MV3 service-worker target never became
available; setup and LaunchServices completed, and the final DevTools retry
reported connection refusal. This is upstream browser drift, not evidence
against the new worker: the legacy job does not build or invoke the new Rust
observer. The extension/webRequest contract is therefore pinned to the exact
proven `.77` version for reproducibility.

The new observer then exposed a separate `.138` macOS packaging failure. PR
runs `31545667200` and `31546818641` both copied the setup action's complete
extensionless bundle into a real private `.app`, but LaunchServices exited
without creating any exact profile-owned Chrome process. Downloading the same
official arm64 archive locally reproduced the failure: both the source and
private copy lack `_CodeSignature/CodeResources`, and
`codesign --verify --deep --strict` reports `code has no resources but signature
indicates they must be present`. Ad-hoc deep signing made LaunchServices create
a process but the DevTools listener disappeared before the bounded client could
use it. That workaround would also replace the production signing authority,
so it is rejected. The official
[GitHub macOS image manifest](https://github.com/actions/runner-images/blob/main/images/macos/macos-15-Readme.md#browsers)
already lists installed Google Chrome. Run `31547878092` temporarily omitted
the executable override and let the worker discover and verify that installed
browser through the exact production bundle/team boundary. The run
created the exact profile-owned main process through that boundary, but the
browser remained silent and did not publish `DevToolsActivePort` within the
fixed ten-second startup budget. The same path passed twice locally on signed
Google Chrome 151 in 10,797 and 15,785 ms end to end, including the eight-second
observation and cleanup. Hosted CI therefore pins the packaged observer to the
already-proven `.77` Chrome-for-Testing bundle as well; production
current-Chrome compatibility is evidenced by the exact local signed-browser
runs rather than by relaxing the hosted startup or accepting an ad-hoc
signature.

Pinned packaged run `31549041776` then completed the hidden worker, exact
hanging request, result submission, and launcher cleanup. The only failure was
the harness's final residue query: its broad
`slipstream-browser-probe-*` glob also selected the harness's own live
`slipstream-browser-probe-smoke-*` temporary root. The production worker profile
has an exact 32-character lowercase-hex nonce. The residue gate now matches
only that shape, with focused exclusions for the smoke root, non-hex suffixes,
and wrong lengths; no cleanup behavior or product path changed.

The correction passed on exact head
`c9720bb58482ce37ded2dc37f3d8fea0cc39bb10`. Run `31549452164`, packaged job
`93968755542`, produced exactly one hanging main-document request and one
`navigation_pending` result in 13,009 ms. The sandbox remained enabled, no
window was visible, the worker profile and exact Chrome family were absent
after cleanup, and later packaged lifecycle stages passed. The same run passed
common job `93968755462`, Windows-adapter job `93968755558`, and pinned legacy
Chromium job `93968755604`; audit run `31549452162` passed dependency job
`93968755330` and vendored-Geph job `93968755382`. This closes the isolated
observer qualification, not the remaining daemon composition and original
navigation-completion gate.

Code discovery for the following correlation slice attempted the repository's
required knowledge-graph search first, but the MCP transport returned
`Transport closed`. The fallback was therefore limited to exact v3 signal,
active-relay, and native-message symbols. That inspection confirms the existing
browser extension correlates only a tab it owns: `onBeforeRequest` records its
request start, `chrome.tabs.get` proves the same tab still has the same pending
host, and the daemon matches that timestamp to one live relay. A separate
headless probe cannot reuse that authority merely by loading the same host; the
next design must use an owned daemon-issued probe identity tied to the original
relay, or choose a local browser surface that actually owns the original
navigation. Expanding the existing semantic signal with an unbound hostname is
not acceptable.

The following closed fixture must prove that the worker's evidence can be
correlated to one original pending relay and that the original navigation
completes. A synthetic worker page by itself cannot authorize production
routing. Installed package size, update/uninstall behavior, idle cost, and
clean-profile behavior remain separate product gates.

Branch `codex/owned-browser-probe-correlation` now implements that closed
daemon-side seam without composing a runtime worker and freezes its job/result
shape in `contracts/pending-navigation-probe-v1.json`. The daemon mints a
random 128-bit capability only for an already-live relay that independently
satisfies the existing public unknown-host, eight-second idle, low-byte,
complete TLS record, and policy exclusions. The capability retains the exact
relay object, host, browser-request start, and local recovery stage; it is
process-local,
one-shot, capped at 32 entries, expires after 30 seconds, and is revoked when
the relay closes. Its result must report the same host/start after a separate
eight-second `navigation_pending` observation. A valid capability is consumed
even if wrong-host, early, expired, rebound, or otherwise invalid, and replay is
inert. Acceptance calls the existing local-stage reducer on the bound relay,
never another same-host lookup. The async fixture starts two same-host relays
with the same request timestamp and proves only the capability owner exits;
the second remains open. Focused relay and traffic verification covers 556
tests; the complete daemon suite passes 854, script tests pass 278, and the
unchanged Chromium companion passes 24. The next boundary is owner-only
job/result IPC plus a lazy worker that cannot recursively create its own probe
jobs; neither is runtime-composed yet.

PR #326 adds the next closed boundary as a
dedicated owner-only local protocol, not an extension/native-message variant.
The contract freezes `/var/run/slipstream-browser-probe.sock`, console-user
mode `0600`, exact versioned `claim` and `submit` envelopes, and a 2 KiB request
cap. The current fixture uses a temporary path and proves ownership plus exact
socket removal, so no production socket is created. The broker copies only the
existing privacy-bounded job, retains at most 32 entries, rejects stale or
future issue times, derives one monotonic expiry, leases a claim for five
seconds, and redelivers it after worker loss only while the original 30-second
capability remains live. Submit removes the queue copy and calls the existing
capability reducer; it has no independent relay-selection authority. The full
daemon suite passes 861 tests. The module is present in the script install
payload for reproducibility, but no socket supervisor, poller, browser process,
or routing effect is composed. Script tests pass 278 and the unchanged
Chromium companion passes 24. Python compilation, JSON parsing, project
continuity, and `git diff --check` also pass. PR #326 merged as
`2f37488d3c55f3ca29a622f6cc00455267ce1028`; exact-main CI `31538670468`,
dependency audit `31538670392`, and Windows qualification `31538670429`
passed for that SHA. Lazy lifecycle and a proof that worker traffic cannot
recursively create probe jobs remain the next gate.

PR #327 from branch `codex/lazy-pending-navigation-worker` adds that
closed lifecycle seam without pretending that a browser is already composed.
A one-shot client checks the exact owner UID and mode `0600` before connecting,
applies the same 2 KiB frame limit in both directions, rejects duplicate or
expanded responses,
and exposes only claim and submit. The lazy controller creates no thread until
the broker has a live job, admits only one blocking worker, stops as soon as the
queue is empty, and retries a vanished worker only after the existing
five-second lease. Host-level exclusion in the daemon now refuses a second
capability while any capability for that normalized host is live. A worker's
synthetic same-host relay therefore cannot recursively create another job; the
host becomes eligible again only after the original capability is revoked or
consumed and the worker relay has closed. Focused coverage passes 16 tests and
the complete daemon suite passes 866. No production socket, browser, process
launcher, PF rule, DNS setting, proxy, PAC, VPN, or route effect is added by
this seam. The next gate is the real sandboxed observer plus exact console-user
launch/cleanup, followed by proof that its result completes the original
navigation.

All six PR checks passed. PR #327 merged as
`86966e9e93b6344c13c5704f311e5468be17a35c`; exact-main CI `31541339436`,
dependency audit `31541339377`, and Windows qualification `31541339387`
passed for that exact SHA.

Branch `codex/sandboxed-browser-probe-worker` implements the next closed slice
without creating the production socket or wiring the daemon lifecycle. The
existing packaged Slipstream executable has one exact hidden worker argument,
so no second executable, embedded browser engine, Chrome extension, publisher
account, or user-profile setup is needed. The root-side launcher prepares one
random owner-private plist and log directory, bootstraps the packaged worker in
the active console user's Aqua domain, verifies its exact UID and command, and
removes only that verified job and runtime after exit. The worker itself asks
LaunchServices to open installed Chrome in sandboxed unified-headless mode with
extensions disabled and a fresh mode-`0700` profile. It retains no ordinary
idle process or thread. The production Chrome bundle is admitted only from the
fixed system or user Applications path, under the current user or root, without
world-write permission, after code-signature verification and exact Google
bundle/team identity. The installed workstation copy uses ordinary `0775`
owner/admin permissions, so rejecting every group-writable bit would reject a
valid signed Chrome; signature identity plus the world-write prohibition is the
compatible boundary.

The worker uses the local Chrome DevTools Protocol only for the exact synthetic
`https://host/` main document. `Network.requestWillBeSent` starts the separate
eight-second observation. Response headers are not completion; only the exact
document's `Network.loadingFinished` is. A correlated redirect is detected by
the reused document request ID before the redirect event's destination URL is
compared with the synthetic target. Redirect, load failure, or navigation error
are terminal, while an exact document request that remains outstanding for the
full interval is `navigation_pending`. A terminal
observation consumes its one-shot capability through the broker but is rejected
by the route reducer and therefore has no route effect. The worker closes the
browser, revalidates and removes only the exact profile-owned Chrome family and
LaunchServices waiter, waits for stable absence, and removes the profile before
submitting either outcome. Production paths are fixed. Executable, socket,
origin, resolver, and certificate overrides require the complete disposable
GitHub Actions gate. The packaged hosted gate materializes only the pinned
complete `.77` Chrome-for-Testing root into its private `.app`; production never
adapts an extensionless bundle and retains exact installed-Google signature,
bundle-ID, and Team-ID admission. The deterministic local HTTPS origin, socket,
resolver, and certificate remain disposable overrides. That gate requires one
hanging
main-document request, one
privacy-bounded pending result, no `--no-sandbox`, no visible window, no profile
residue, and at most 25 seconds end to end.

PR #328 merged the isolated observer as
`aa6288da945a2551be4203fbda2965907b285ad2`; exact-main CI, audit, and Windows
qualification passed. PR #329 then merged production composition as
`a2312a54949102be5a5fc2abb4a341078f591b55`; its exact-main CI
`31553860792`, audit `31553860796`, and Windows qualification `31553860798`
passed. The daemon starts the owner-only socket supervisor, queues a job
directly from the existing complete-record idle observer, wakes the single lazy
worker, and performs exact stale worker cleanup during startup and uninstall.
The ordinary path retains no browser or worker thread. A deterministic
relay-to-job-to-result fixture proves only the bound live relay advances.

A separate local signed branded-Chrome HTTPS diagnostic provided the missing
retry compatibility observation: the first top-level request remained open for
8.2 seconds and closed without an HTTP response; the original Chrome page then
issued a second request to the same URL and loaded its CSS, JavaScript, image,
and ready callback without an extension or reload command. The ordinary pinned
Chromium job now freezes that behavior with an extension-free scenario. This
does not by itself qualify installation, update, exact packaged uninstall,
idle cost, or the complete composed original-navigation transaction; those
remain release gates until their matching evidence passes.

Branch `codex/qualify-composed-original-navigation` adds the first complete
installed-package transaction to the ordinary packaged lifecycle job. A fresh
extension-free Chrome process resolves one `.invalid` fixture hostname to a
globally routable numeric identity so the real PF and public unknown-host relay
gates remain active. Only under exact `CI=true`, `GITHUB_ACTIONS=true`, and
`SLIPSTREAM_DISPOSABLE_CI=1` markers may the connector map that one configured
hostname/IP/443 tuple to a loopback TLS server. Missing markers, a noncanonical
port, a non-global or mismatched IP, a protected/static host, or any other
destination uses the unchanged production endpoint. The daemon-only mapping
is not included in the worker LaunchAgent environment; the launcher continues
to forward only its frozen browser override allowlist.

The shared fixture requires the request order `original -> worker -> original`.
The first original TLS navigation remains live for the daemon's eight-second
complete-record idle gate. The packaged hidden worker then keeps its own main
document pending for another eight seconds and submits the existing bounded
capability. Only then may the daemon advance and close the original relay;
Chrome itself must repeat the unchanged original URL and fetch exactly one CSS,
JavaScript, image, and ready resource. No extension or reload command exists in
the scenario. Before the first request, a three-second installed idle sample
requires the production broker to be owned by the console user with mode
`0600`, the worker runtime to be empty, worker processes and profiles to be
absent, and daemon CPU growth to remain at most one second.

PR #330 merged as exact live main
`9b500a40af3f8ddbc8dff7301b88aca82a7b3484`. Exact-main packaged job
`94001999674` observed the worker root at 16,637 ms and the automatic original
retry at 28,933 ms on the fixture clock, followed by exactly one CSS,
JavaScript, image, and ready callback; the separately measured captured Chrome
transaction completed in 25,003 ms without an extension or manual reload and
left no worker residue. The prior three-second idle sample had zero worker
processes/profiles, an empty worker runtime, a mode-`0600` broker, and 490 ms
daemon CPU growth. The lifecycle preserved its sentinel connection and PF
state, left global PF unchanged, and uninstalled cleanly. Exact-main common,
Chromium, Windows adapter, dependency, Geph-vendor, AMD64 Wintun, and ARM64
Wintun jobs also passed.

The failed attempts exposed a real packaging defect rather than a browser or
relay failure: the daemon's default worker path assumed
`/Applications/Slipstream.app`, while the lifecycle correctly installed the
frozen daemon from the exact built app bundle. The frozen installer now derives
only the sibling `Contents/MacOS/slipstream`, rejects an absent, symlinked,
non-executable, or group/world-writable worker, XML-escapes the path, and pins
it into the root-owned LaunchDaemon environment. Normal routing remains usable
if that optional worker later disappears; the private log records only the
bounded worker failure class.

Branch `codex/qualify-active-worker-uninstall` adds the remaining installed
ownership transaction. A fresh exact fixture keeps the original Chrome request
and correlated worker request pending. Before uninstall the gate requires one
matching live Aqua LaunchAgent PID, packaged worker process, private Chrome
profile, and owner-private runtime directory. The first packaged attempt proved
that a hosted console user's live profile is not reliably rooted in `/tmp`.
The corrected gate derives the one exact random `--user-data-dir` only from a
matching non-root Chrome process, requires its owner and mode `0700`, saves that
path before uninstall, and requires it to disappear afterward. It then invokes the normal
installed uninstall and requires the LaunchDaemon, broker, installed payload,
worker LaunchAgent/process/profile/runtime, and the fixture-owned original
Chrome capture all to be absent or stopped. Sentinel connection/state and the
global PF snapshot remain mandatory invariants. This adds no production code
path or normal idle work. Local verification passes 1,185 Python tests plus 54
subtests; the real packaged active-worker transaction remains open.

The next packaged attempt reached the exact active worker and invoked the
normal installed uninstaller, which failed closed before removing the owned
worker. The separate uninstaller inherited the three disposable markers but
not the daemon's complete fixture override set, while stale cleanup correctly
required an exact plist environment. The correction preserves exact matching
in production. Only under all three exact disposable markers may stale cleanup
accept persisted additional values, and then only for the frozen worker
allowlist with the original nonempty, 1024-byte, and NUL constraints. This is
needed to remove the already-owned CI LaunchAgent; it cannot admit a new key,
expand production cleanup ownership, or affect routing.

The following packaged attempt confirmed that the separate CLI uninstaller
also lacks the LaunchDaemon-only worker executable pin. Cleanup now recovers
that exact string only from the still-present root-owned, nonsymlinked,
mode-`0644`, size-bounded LaunchDaemon plist after validating its label,
installed daemon command and port, installed working directory, and canonical
`Contents/MacOS/slipstream` shape. It still validates the active worker's exact
UID, command, random label, plist, and owner-private files before signalling
the LaunchAgent. An absent, mutable, malformed, or mismatched LaunchDaemon
remains a fail-closed uninstall instead of broad process cleanup.

That correction let the next packaged transaction remove every installed and
LaunchAgent/runtime artifact, but the gate still found the exact saved Chrome
profile. The worker's Rust cleanup was never reached because launchd's
`SIGTERM` used the default process termination before `ChromeSession::cleanup`.
The hidden worker now converts only `SIGTERM` into a flag, checks it after each
bounded 250 ms DevTools read, and then runs the same exact-profile process
validation, TERM/KILL sequence, settled-absence check, and private profile
deletion already used on normal completion. Stale cleanup waits no more than
eight seconds for the validated worker PID to exit, requires its private stderr
to contain only the bounded `worker_terminated` class, and only then performs
`bootout`; failure does not authorize a broader Chrome scan or cleanup.

PR-head packaged job `94013960155` on
`ef1d465a97e176f208179336c8e6249cdedbc3fd` passed this boundary. Before
uninstall it proved exactly one worker process, exact live profile, private
runtime directory, and loaded matching LaunchAgent with root channels
`original -> worker`. The normal installed uninstaller then left worker cleanup
and the original Chrome capture clean, installed state absent, the lifecycle
sentinel connection/state preserved, global PF unchanged, and final uninstall
clean. The same run retained the normal idle boundary: zero worker processes or
profiles, a mode-`0600` broker, and 590 ms daemon CPU during three seconds.

PR #331 merged as exact qualified product-code main
`aa10f16409ab8775647749517f79faea7b066926`. Exact-main packaged job
`94017024721` repeated the complete active-worker uninstall: one worker,
profile, runtime, and loaded LaunchAgent before uninstall; clean worker and
original-capture cleanup plus absent installed state afterward; preserved
sentinel connection/state and unchanged global PF. Its idle sample retained
zero workers/profiles, mode-`0600` broker, and 400 ms daemon CPU over three
seconds. Exact-main common, Chromium, Windows adapter, dependency audit, Geph
vendor, AMD64 Wintun, and ARM64 Wintun jobs also passed.

## Adjacent Routing Projects Audit (2026-08-02)

This audit read implementation code at the commits below rather than treating
project READMEs as proof. The comparison is against Slipstream's current
ownership, exact-host, fail-closed, external-state, and route-class invariants.
It did not install software, import endpoints, open listeners, or change the
workstation.

| Project | Reviewed commit | Code-backed finding | Slipstream decision |
|---|---|---|---|
| [`celzero/rethink-app`](https://github.com/celzero/rethink-app) | `d9140d3cbe09` | Android network callbacks become explicit added/lost/capability/link-property events; policy separates restart preference, validation monitoring, bounded delays, and deterministic active/unmetered/metered ordering. | M4 architecture reference for the Android adapter. Copy the event/reducer contract, not the full VPN implementation. |
| [`xvzc/spoofdpi`](https://github.com/xvzc/spoofdpi) | `90441f46c36b` | TLS desync has typed SNI/random/chunk/first-byte/custom segment plans; optional fake sends use observed remote TTL and ordinary segmentation can continue when the fake send fails. | Near-term reference for typed, testable local-strategy plans. TTL-derived packet work is M5-only and requires real packet evidence. Never adopt broad system proxy, TUN, or DNS mutation. |
| [`enfein/mieru`](https://github.com/enfein/mieru) | `83dc9e2d7429` | The protocol exposes lifecycle state, multiplex scheduling, pending counts, disable/idle state, bounded padding, and broad tests. | M5 reference for bounded scheduling, backpressure, session reuse, and owner cleanup. GPL-3.0 code is reference-only and Mieru is not a route-classification dependency. |
| [`F0rc3Run/F0rc3Run`](https://github.com/F0rc3Run/F0rc3Run) | `b5476c829339` | The tree is generated proxy/config/stat data with no source generator, validation workflow, or tests in the reviewed commit. | Reject as a runtime source. Mutable public endpoints and secrets have no acceptable provenance; at most use sanitized data as offline parser fixtures. |
| [`therealaleph/MasterHttpRelayVPN-RUST`](https://github.com/therealaleph/MasterHttpRelayVPN-RUST) | `b37f7beb4e44` | Relay retry distinguishes definitely-unsent from maybe-sent requests, fans out only replay-safe methods, serializes non-idempotent requests, and stops retries on confirmed quota evidence. Framed HTTP readers reject premature EOF. | Near-term reference for request replay classification and pre-send/post-send evidence. Reject its Apps Script/VPS relay backend and never extend close-delimited HTTP EOF rules to WebSocket or streaming responses. |
| [`belotserkovtsev/Ladon`](https://github.com/belotserkovtsev/Ladon) | `8af5e68cadea` | Diagnostics separate TCP, TLS, and HTTP stages, compare TLS 1.3/1.2, retain DNS-observed endpoints, distinguish HTTP 451, and consult a clean vantage only after local failure. Its reducer preserves a local blocked verdict when the remote vantage is unavailable. | Near-term diagnostic classifier, but remote comparison is never route authority. Remote failure or absence must remain unknown and cannot authorize Geph; eTLD+1 aggregation is diagnostic-only. |
| [`litvinovtd/qeli`](https://github.com/litvinovtd/qeli) | `fd8d402f4b39` | Route setup is re-read after mutation, incomplete composite routes fail closed, and prewarmed Wintun ownership is disposed if transfer never completes. | M4 reference for Windows transactional ownership and complete-or-fail route state. AGPL-3.0 code is reference-only; host-wide full-tunnel mutation is outside Slipstream's boundary. |
| [`cheburnetik/AutoConnector_for_Telegram`](https://github.com/cheburnetik/AutoConnector_for_Telegram) | `72fa0ee8c022` | The project grades a check fully healthy after opening the proxy, performing Obfuscated2 with the proxy secret and Telegram DC, sending `req_pq_multi`, and receiving `resPQ`; its FakeTLS persistence grade is weaker and the project has no detected tests. | `resPQ` is stronger protocol-aware liveness than TCP connect but is not authenticated Telegram reachability. A production canary must select a known Telegram RSA fingerprint and continue far enough to prove possession of its private key. Do not import public proxy feeds; Telegram remains separate from Geph. |
| [`MustafaBaqer/VestraNet-Nodes`](https://github.com/MustafaBaqer/VestraNet-Nodes) | `2da9786c8f64` | The reviewed tree contains subscription/protocol lists and translated documentation, but no source generator, validation workflow, or tests. | Reject as a runtime source for the same provenance, privacy, and revocation reasons as F0rc3Run. |
| [`refraction-networking/uquic`](https://github.com/refraction-networking/uquic) | `bea508ff0d81` | The quic-go fork exposes transport-parameter ordering and suppression with tests; one shuffle path uses global `math/rand`, so output is not independently stable unless the caller controls global state. | M5-only reference for scoped QUIC fingerprint experiments. Any implementation must be deterministic, target-specific, DNS-observed, and backed by a packet adapter; never block or rewrite UDP/443 globally. |
| [`Scratch-net/telego`](https://github.com/Scratch-net/telego) | `83fe8faf8bb8` | The Telegram probe performs a direct/SOCKS connection and a 64-byte garbage handshake, but accepts success after the read closes or times out and avoids IPv6 through SOCKS. | Retain the lesson that TCP connect is insufficient and avoid impossible address-family claims; reject its false-positive success rule. Prefer the MTProto-aware probe and authenticated continuation above. |
| [`yanisplugg/olcvpn-client`](https://github.com/yanisplugg/olcvpn-client) | `c2693462741d` | Its transport layer records immutable pong/missed-pong/reconnect snapshots, detects control staleness, reacts to wake/network events, and verifies real Telegram reachability before caching an endpoint. | M5 reference for application/control-plane health feedback and event-triggered retry. Do not vendor the large GPL/multi-license monorepo or its bundled transports. |
| [`tiredvpn/tiredvpn`](https://github.com/tiredvpn/tiredvpn) | `50a74a80ad23` | Connection management separates network-down from strategy failure, reuses an active multiplexer, skips expensive preflight on hot reconnect, and implements sliding-window/half-open circuit recovery. | Later refinement for existing scoped circuits and backend reuse. AGPL-3.0 code is reference-only; do not copy its full-VPN or broad strategy ladder. |
| [`kian-irani/mhrv-setup-full-tunell`](https://github.com/kian-irani/mhrv-setup-full-tunell) | `b59c1f26b1e3` | The installer runs mutable remote shell as root, resets UFW, pulls tag-only images, replaces containers, and prints an authentication secret; update rollback is image-name based. | Reject implementation and supply-chain model. Only the human-readable setup/rollback presentation is useful. Slipstream must pin provenance, preserve external firewall state, and never log secrets. |
| [`Bes-js/MacDPI`](https://github.com/Bes-js/MacDPI) | `3dedf72af3d0` | The SwiftUI wrapper installs SpoofDPI through Homebrew, starts it with system-proxy and DoH flags, infers success from command output, and has no detected tests. | UI/process-state reference only. Reject runtime Homebrew, shell-string control, output-text success parsing, and system proxy/DNS ownership. |

### Near-term contracts

1. Add a diagnostic-only clean-vantage result type derived from Ladon's staged
   probing. It may explain likely local DPI versus origin/WAF/rate-limit/geo
   denial, but it cannot choose a route or fill missing local evidence.
2. Replace Telegram's socket-level readiness with a bounded Obfuscated2
   `req_pq_multi`/`resPQ` protocol-liveness stage through the exact owned proxy,
   then continue with a known Telegram RSA fingerprint until the peer proves
   possession of its private key. Neither persistence nor `resPQ` alone is
   authenticated health.
3. Express local desync attempts as typed segment plans with stable fixtures,
   borrowing SpoofDPI's vocabulary without importing system mutation or packet
   behavior.
4. Add a language-neutral replay-safety classification: definitely unsent,
   maybe sent, and response started. Only definitely unsent, replay-safe work
   may be retried automatically.

### Platform and later work

- For M4, use Rethink's explicit Android network-event reducer and QELI's
  post-mutation re-read/prewarmed-resource ownership as design references.
- For M5, evaluate uQUIC transport-parameter fixtures, Mieru's bounded
  scheduling/padding, tiredvpn's half-open circuit recovery, and olcRTC's
  immutable link-health snapshots. Each stays behind Slipstream's route policy
  and OS adapter; none justifies a global VPN or UDP rule.
- MHRV relay infrastructure, MacDPI's system-control wrapper, and both generated
  node feeds are rejected. They change trust or workstation ownership instead
  of improving Slipstream's autonomous evidence model.

License boundary: MIT and Apache-2.0 projects may inform an adapted
implementation with required notices. GPL-3.0 and AGPL-3.0 projects are
behavioral references only unless a separately reviewed licensing decision is
made. No code or generated endpoint list from this audit was copied.

## Windows Userspace Stack Selection (2026-07-23)

The pure packet-flow contract needs a userspace TCP/UDP stack before raw Layer
3 packets can become owned flows. The selection gate evaluated three current
families without loading Wintun, opening sockets, or mutating the workstation:

- [`smoltcp 0.13.1`](https://docs.rs/smoltcp/0.13.1/smoltcp/) exposes explicit
  polling, caller-supplied device tokens, and fixed socket, fragmentation, and
  reassembly storage. Exact features and the crates.io checksum are frozen in
  `windows-userspace-stack-selection-v1.json`. The latest version requires Rust
  1.91, so it lives in a separate evaluation crate; the production core and
  Windows adapter keep their existing MSRV and dependency graph.
- [`ipstack 1.0.1`](https://github.com/narrowlink/ipstack) converts packets to
  async accepted streams, but the reviewed implementation uses unbounded Tokio
  channels for accepted streams and packet delivery. Its background-task and
  queue ownership cannot satisfy the current fixed memory and cancellation
  contract without maintaining a fork, so it is not selected.
- [`tun2proxy`](https://github.com/tun2proxy/tun2proxy) currently uses
  `ipstack` and also owns routing, DNS, and proxy orchestration. Those are
  application-level effects that Slipstream must keep behind its own policy,
  coexistence, and rollback contracts; the project is useful research but not
  a reusable stack boundary here. The older `ipstack-geph` crate was also not
  selected: its published source points at a repository that was not available
  during review and it does not improve the ownership boundary.

The fake Layer 3 qualification proves deterministic IPv4/IPv6 TCP round trips,
IPv4 and below-MTU IPv6 UDP, IPv4 outbound fragmentation plus inbound
reassembly, dual-stack UDP checksum rejection, and exact frame/socket limits.
It also freezes an important limitation rather than hiding it: the selected
version's dispatch path states that IPv6 fragmentation is unimplemented and
drops an oversized packet without emitting a frame. Incoming IPv6 fragment
reassembly is not implemented by the selected stack either: the feature flag
exposes Fragment Header wire types and shared bounded storage, but the IPv6
ingress path sends `Next Header = Fragment` through its unsupported-protocol
branch. An executable raw-fragment test confirms that no UDP payload reaches
the socket. The additive
`windows-userspace-stack-ipv6-fragment-input-v1.json` contract therefore
qualifies a separate pre-stack normalizer instead of mutating frozen selection
v1. It reconstructs exact in-order and out-of-order packets inside fixed
assembly, payload, fragment-count, and timeout bounds, rejects overlap and
conflicts, and delivers the completed packet to the selected stack with the
original UDP source endpoint. RFC 6946 atomic fragments are reconstructed
without allocating, expiring, or otherwise touching reassembly state, including
when their identification collides with an incomplete assembly or both bounded
slots are occupied. It accepts only a Fragment Header immediately after the
IPv6 base header. The additive capture-fragment effect contract now classifies
through frozen capture v4 before any fragment-state operation and binds each
ordinary assembly to one exact capture generation, flow, source, destination,
transport, ports, and policy result. Its deadline is the earlier of the
standalone 60-second fragment timeout and the capture evidence expiry, so v4
limits the composed state to five seconds. Direct passthrough and malformed or
mismatched input allocate nothing; same-identification input from another flow
cannot evict its owner. This remains a test-only composition outside native
packet effects and production composition.

Selection is not integration. Capture v4 now extends frozen capture v3 only
after policy classification and retains the original client source address and
port. Userspace-flow-binding v1 joins that endpoint to an already-admitted
frozen packet-flow-v1 capability only when the exact generation, flow ID,
transport, destination address/port, IP family, active policy, and expiry
agree, then retains that exact admission capability for open-transition
verification. Opening also requires the complete reducer-issued backend-open
and idle-deadline command set and must exactly equal a fresh reduction from its
supplied full predecessor. Every payload and active reconciliation transition
must also equal a fresh reduction from its supplied full predecessor and
configuration while preserving that complete admission capability. The owner
retains the exact full registry as a bounded cursor, including unrelated
transition progress, so a stale target-only snapshot cannot roll it back. Userspace
byte-owner v1 now bridges actual payload through an injected
atomic effect: it retains exact bytes only when the supplied packet-flow
predecessor equals its last snapshot, the accepted queue grows by the exact
declared length, and the transition supplies exactly the permitted forwarding
authorization. It preserves queued client payload in a non-forwardable state
until an exact `BackendReady` authorization. Delivery preflights the exact
acknowledgement from the current full registry and global watermark before the
effect, then advances the retained state only after success. It prevents replay of a committed
prefix. Generic reconciliation rejects `Forwarded` while the owner exists, so
the injected effect cannot be bypassed. A terminal final acknowledgement
releases its empty owner in the same successful commit even when bounded
terminal-history pruning removes the flow from the reducer output. Cleanup
stays event-scoped: ordinary terminal evidence removes only
its exact inactive flow, while explicit generation retirement is bounded by the
packet-flow high watermark. Before either path releases bytes, its transition
must exactly equal a fresh reduction from the supplied full registry, including
unrelated-flow progress. The selected stack is still not instantiated in the
Windows adapter. Native connector effects, disposable AMD64/ARM64 packet flow,
and production service-host composition remain closed.

## Windows Packet Capture Selection (2026-07-18)

### Why Slipstream will not own a kernel driver

Microsoft requires a driver submission to be certificate-signed and requires
an EV certificate associated with the Hardware Dev Center account for
attestation or WHCP submission. The alternative development path enables
Windows test-signing mode, may require disabling Secure Boot, and is not an
acceptable user installation model:

- [Driver code signing requirements](https://learn.microsoft.com/en-us/windows-hardware/drivers/dashboard/code-signing-reqs)
- [Loading test-signed drivers](https://learn.microsoft.com/en-us/windows-hardware/drivers/install/the-testsigning-boot-configuration-option)

Slipstream therefore will not build, distribute, or seek production signing
for its own WFP callout. The already-frozen `windows-wfp-*` fixtures remain
useful records of safe stream-redirection ownership and teardown, but they are
dormant research contracts rather than the Windows shipping architecture.
This removes the kernel-driver certificate blocker; optional signing and
reputation for the userspace application remain a separate release concern.

### Selected primitive: official Wintun

[Wintun](https://www.wintun.net/) publishes precompiled, signed DLLs that may
be distributed unchanged with software. Version 0.14.1 includes AMD64 and
ARM64 builds and exposes an L3 adapter for userspace IPv4/IPv6 packet handling.
It is a local adapter API, not the WireGuard network protocol: this choice adds
no WireGuard tunnel, peer, endpoint, or wire traffic.
It therefore avoids a Slipstream-owned driver certificate, but it is not a
drop-in replacement for the old WFP stream boundary: Wintun supplies packets,
not an accepted TCP socket or original-destination context.

`vendor/wintun/SOURCE.json` pins the official archive URL, archive and license
hashes, publisher and signing-certificate identity, plus the exact AMD64 and
ARM64 DLL sizes, SHA-256 hashes, and PE machine values. The official archive is
`750540` bytes with SHA-256
`07c256185d6ee3652e09fa55c0b673e2624b565e02c4b9091c79ca7d2f24ef51`.
Its architecture DLLs are not committed to this repository.

Static inspection of both PE certificate tables produced the same WireGuard
LLC signer-certificate SHA-256,
`c9e1b3127c2f1312056d49a93ac4bd700393fd323d2bf3b2235aff52bea8d136`.
The disposable Windows 11 ARM64 VM also exposed the embedded PKCS#7 signer and
DigiCert timestamp chain with `certutil` without loading the DLL. This is
provenance evidence, not a substitute for the next native `WinVerifyTrust`
qualification; an expired leaf can remain valid only when Windows accepts its
trusted timestamp.

`contracts/windows-packet-adapter-v1.json` and pure Rust
`packet_adapter::v1` currently do only three things:

- admit caller-provided artifact evidence when every pinned package, DLL,
  architecture, Authenticode publisher, signer, and timestamp field matches;
- prepare a non-authorizing candidate only when fresh resolver evidence binds
  the canonical policy host to an observed public exact `/32` or `/128`
  destination whose active classification is `local_bypass` or `geo_exit`;
- reject that candidate unless opaque, complete, generation-bound evidence for
  the destination contains only canonical hosts with the same active route
  class and strategy.

IPv6 admission is frozen against the
[IANA IPv6 Global Unicast Address Space](https://www.iana.org/assignments/ipv6-unicast-address-assignments/ipv6-unicast-address-assignments.xhtml)
snapshot dated 2025-10-10. IANA states that unlisted space within `2000::/3`
is reserved; the contract therefore uses the allocated-prefix list rather than
treating the whole assignable block as globally routable. Special-purpose
exceptions also follow the
[IANA IPv6 Special-Purpose Address Registry](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml).

No current code downloads or loads `wintun.dll`, creates an adapter, installs a
route, handles a packet, changes the default route, or composes network effects
into the production Windows service. External DNS, proxy, PAC, and VPN state
remain read-only.

### Native artifact collector

The Windows collector opens the already-staged archive, license, and DLL with
`FILE_FLAG_OPEN_REPARSE_POINT` and read-only sharing, verifies each final path,
and hashes each exact handle. It parses only the bounded DOS and PE headers for
the machine value. The DLL stays open while its same handle is supplied through
`WINTRUST_FILE_INFO.hFile` to
[`WinVerifyTrust`](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/nf-wintrust-winverifytrust),
which prevents a path replacement between hashing and signature validation.

The Authenticode operation uses no UI and
`WTD_CACHE_ONLY_URL_RETRIEVAL`; it does not perform hidden online revocation
lookups. A result is valid only when Windows returns exact success, the leaf
certificate organization is `WireGuard LLC`, its SHA-256 matches the pinned
certificate, and the provider exposes a successful timestamp countersigner.
Every verification state is closed through `WTD_STATEACTION_CLOSE`. Microsoft
documents both the optional held handle in
[`WINTRUST_FILE_INFO`](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_file_info)
and the required verify/close lifecycle in
[`WINTRUST_DATA`](https://learn.microsoft.com/en-us/windows/win32/api/wintrust/ns-wintrust-wintrust_data).

The returned native admission is non-cloneable and retains the read-only DLL
handle. No loader exists in this change. CI first verifies the official archive
length and SHA-256 before extraction, then asks the collector to admit both the
AMD64 and ARM64 DLLs and reject a changed copy. Adapter creation, exact-route
ownership, packet processing, and production composition remain absent.

### Shared-destination conflict admission

A system exact route is wider than the hostname that motivated it. The same
CDN address can concurrently serve Discord, OpenAI, Google, or an unrelated
direct destination, so one successful DNS answer cannot authorize capture.
The pure conflict gate accepts only an opaque snapshot claiming a complete
owned resolution boundary for that exact address. A partial observation fails
closed. The snapshot is limited to 256 canonical policy hostnames, must be
strictly sorted and unique, must contain the candidate host, and may live for no
more than 30 seconds. Every host is reclassified against the active policy and
must select the same route class and strategy set.

The resulting admission carries the collector generation and expires at the
earlier route or conflict-evidence deadline. It is intentionally not native
authorization.

A later feasibility review rejected the planned native issuer. System DNS is
not a complete observation boundary: Windows supports
[encrypted DNS](https://learn.microsoft.com/en-us/windows-server/networking/dns/dns-encryption-dns-over-https),
applications may own their resolver path, and a suffix policy represents an
unbounded set of concrete hostnames.
[Wintun](https://git.zx2c4.com/wintun/about/) exposes L3 packets rather than an
accepted stream with trusted hostname or original-destination context.
Advancing a generation whenever the *observed* cache changes would therefore
measure cache freshness, not shared-destination completeness.

Packet-adapter v1 remains frozen with no route effect. Any successor must use
exact routes only as a capture mechanism and reclassify each flow from bounded
in-band evidence. A flow with missing, encrypted, or otherwise ambiguous
hostname evidence must remain direct passthrough. That design must also prove
that Slipstream's outbound sockets cannot re-enter its own adapter, that route
activation does not strand pre-existing flows, that capture expires and is
removed promptly, and that an external VPN remains unmodified and usable.
Windows exposes explicit per-socket interface selection such as
[`IP_UNICAST_IF`](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ip-socket-options),
and
[`IPV6_UNICAST_IF`](https://learn.microsoft.com/en-us/windows/win32/winsock/ipproto-ipv6-socket-options),
but the v2 feasibility gate must prove the complete IPv4/IPv6 behavior rather
than assume that one socket option solves loop avoidance. Wintun exposes the
adapter LUID through its
[`WintunGetAdapterLUID`](https://git.zx2c4.com/wintun/tree/api/wintun.h?h=0.14.1)
API. A future read-only collector must obtain the pre-capture route through
[`GetBestRoute2`](https://learn.microsoft.com/en-us/windows-hardware/drivers/network/getbestroute2),
revalidate its current interface index through
[`ConvertInterfaceLuidToIndex`](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-convertinterfaceluidtoindex),
record the baseline route epoch, and after activation repeat the read-only
best-route/source lookup constrained to that preserved egress interface. The
current source must exactly match the baseline; interface identity alone does
not prove that an address remains selected. Installing the exact owned capture
route
is itself an expected epoch transition, so a separate trusted issuer must
serialize that operation and attest its destination, exact host prefix,
capture interface, previous epoch, and active epoch. Every later
[`NotifyRouteChange2`](https://learn.microsoft.com/en-us/windows/win32/api/netioapi/nf-netioapi-notifyroutechange2)
epoch advance invalidates the admission.

`windows-packet-egress-v1` freezes only the pure admission produced from that
future trusted evidence. It permits any non-capture egress selected by the
system, including an external VPN, and contains no interface-type allowlist.
IPv4 special-purpose ranges, including the deprecated `192.88.99.0/24` 6to4
relay block, fail closed. Public IPv6 destinations are frozen against the
[IANA IPv6 Global Unicast Address Space](https://www.iana.org/assignments/ipv6-unicast-address-assignments/ipv6-unicast-address-assignments.xhtml)
snapshot dated 2025-10-10 and cross-checked against the 2025-10-09
[IPv6 Special-Purpose Address Space](https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry.xhtml);
the positive allocation table is not sufficient by itself. Assigned but
non-global ORCHIDv2 `2001:20::/28` and DET `2001:30::/28`, plus unlisted,
documentation, and discard-only ranges, fail closed. The
plan records the platform-specific socket-option value but does not call the
option. Therefore its vectors prove stale-, special-purpose-, and
self-interface rejection, not that real packets avoid a competing capture
route; that remains a disposable native AMD64/ARM64 gate. The serializable
activation record is deliberately not authorization to mutate the route table.
The native issuer remains closed until it can prove that the record describes
Slipstream's exact serialized transition rather than hiding an unrelated
concurrent route change.

### Remaining safety gates

An exact IP route is still broader than a hostname because CDN destinations
can be shared. A candidate plan is therefore not sufficient authorization for
a route-table mutation. Native work remains ordered as follows:

1. Completed: collect artifact evidence through read-only Windows APIs and
   qualify the official package plus tamper rejection on disposable AMD64 and
   ARM64 Windows without loading the DLL or creating an adapter.
2. Completed as a pure contract: freeze packet-route v1 and specify a
   capture-only v2 boundary. Backend authorization must come from bounded
   per-flow evidence; missing or opaque hostname evidence stays direct.
3. Completed on native AMD64 and ARM64: load only the exact admitted DLL,
   create one unique adapter and minimum session, and prove bounded cleanup
   after both ordinary close and abrupt termination of the exact owner process.
   These gates configure no address or route.
4. Current: keep `windows-packet-egress-v1` pure while adding a trusted
   read-only route collector, an exact owned-transition issuer, and a
   disposable IPv4/IPv6 socket fixture. Prove
   actual outbound loop avoidance under a competing capture route, activation
   safety for existing flows, bounded capture expiry/removal, and explicit
   coexistence with an already-active external VPN on both native
   architectures.
5. Only if that feasibility gate passes, define owned adapter and exact-route
   transactions with crash-safe rollback, then select and bound a userspace
   IPv4/IPv6 and TCP/UDP stack. Prove that direct,
   local-bypass, and geo-exit packet flows retain the shared policy invariants;
   Discord and YouTube must never acquire a Geph edge.
6. Qualify crash, reboot, sleep/wake, update, uninstall, route churn, and
   external DNS/proxy/PAC/VPN coexistence on disposable AMD64 and ARM64 hosts.
7. Compose the adapter into the production service only after every earlier
   gate passes and teardown leaves no adapter, route, process, or durable
   ownership residue.

WinDivert remains unsuitable for the current ARM64 gate and would also require
packet reinjection/NAT ownership. System proxy/PAC would mutate user settings.
Npcap, ETW, and pktmon are observation tools rather than a controlled routing
primitive. None is a production fallback for a failed Wintun qualification.

## Codebase Graph

- Observed on 2026-07-08: the configured `mcp__codebase_memory_mcp` tool failed
  in the active Codex session with `Transport closed`.
- The graph backend itself is healthy. `codebase-memory-mcp cli list_projects`
  works, and manual JSON-RPC over stdio works for `initialize`, `tools/list`,
  and `tools/call list_projects`.
- `/Users/aiwaki/.codex/config.toml` now sets `CBM_LOG_LEVEL=error` for
  `codebase-memory-mcp`.
- `/Users/aiwaki/.local/bin/codebase-memory-mcp` is a wrapper that forces
  `CBM_LOG_LEVEL=error` and executes the original binary at
  `/Users/aiwaki/.local/bin/codebase-memory-mcp.bin`.
- The active Codex session appeared to keep a stale failed MCP transport and did
  not invoke the wrapper. Until a session reloads tools, use
  `codebase-memory-mcp cli` as the graph-backed discovery path.
- Observed again on 2026-07-13: indexing the fresh daemon-recovery worktree
  timed out after 300 seconds, and the following graph search also stalled.
  The CLI `list_projects` path remained healthy. Discovery continued from the
  current `main` graph plus narrow `rtk` source searches. Re-index after the MCP
  process or Codex session is restarted.
- Observed again on 2026-07-18 while indexing the clean Windows-controller
  clone: the MCP transport returned `Transport closed`. The controller audit
  continued from exact `main` source and narrow symbol/string searches; no stale
  graph result was treated as current evidence. A later `list_projects` call in
  the Wintun continuation failed with the same transport error, so that work
  retained the same fallback rather than assuming the graph had recovered.

Indexed routing projects:

- `Users-aiwaki-Documents-Codex-2026-04-30-github-plugin-github-openai-curated-https-slipstream`
- `tmp-slipstream-research-sonic-sonicdpi`
- `tmp-slipstream-research-unblock-unblock-pro`
- `tmp-slipstream-research-sonic-20260708-sonicdpi`
- `tmp-slipstream-research-unblock-20260708-unblock-pro`

Fresh external snapshots checked on 2026-07-08:

- `by-sonic/sonicdpi` at `ebd08f71d33ce8cbeb671742b06054471adbdfd5`
- `by-sonic/unblock-pro` at `a075902efca70392cf7e07f97c85a8b280cb571c`

Fresh external snapshots checked on 2026-07-09:

- `roninreilly/darkware-zapret` at `1d9834a5716d65b6140df24dd64fec350d461bb9`
- `mksglu/context-mode` at `43a2066da943572546ff316ceca79026163be0b1`
- `obra/superpowers` at `d884ae04edebef577e82ff7c4e143debd0bbec99`
- `affaan-m/ECC` at `4130457d674d2180c5af2c5f634f3cae4cbc6c4f`
- `ruvnet/ruflo` at `a444930d88d753e04793f55bd38861e82d9cb062`

## SonicDPI Findings

- The most useful idea is cautious target identity, not a direct strategy copy.
  SonicDPI classifies by TLS SNI, verified QUIC destination, Discord voice
  packet shape, IP-prefix fallback, and sticky flow inheritance.
- SonicDPI explicitly avoids treating every UDP/443 QUIC Initial as YouTube.
  It only upgrades QUIC to YouTube when the destination is verified by prefix
  or DNS evidence. This matches Slipstream's rule: no global UDP/443 handling.
- SonicDPI's default target set covers a broad Discord domain family, including
  updater, status, CDN, auxiliary brand domains, and `discord.media`.
- The engine always observes DNS responses first and uses a DNS cache to
  classify later packets whose SNI is no longer visible. This is a useful model
  for local-bypass health: do not guess UDP/QUIC identity globally, correlate
  it with recent DNS or other host/IP evidence.
- The DNS cache is bounded and time-limited. The useful transferable idea is
  not "own DNS", but "remember verified host-to-IP evidence briefly." The
  current macOS pf/TCP daemon cannot passively observe UDP/53, so this belongs
  either in read-only diagnostics now or in a future packet adapter.
- Slipstream now adds read-only DNS diagnostics to status: active resolver
  detection, `xbox-dns.ru` provider detection, and cached sentinel resolutions
  for Discord/YouTube hosts that flag null, private, or known poison-stub
  answers. This records evidence without changing DNS settings.
- SonicDPI has a lightweight probing model that records wins/losses, ranks
  profiles by a Wilson lower-bound, and gives old entries a small age bonus so
  alternatives get re-tested. Slipstream can borrow this shape for autonomous
  route-health scoring without adding a manual strategy picker to the UI.
- Slipstream now keeps an in-memory local-bypass strategy score per host and
  strategy. Runtime and canary outcomes record wins/losses, cached winners get a
  small bias, stale entries get a small age bonus, and fake-only policies remain
  fake-only.
- 2026-07-09: GitHub API requests were reachable, but Git smart-HTTP transfer
  could hang after the initial refs response while `github.com` and
  `objects.githubusercontent.com` were still classified as `unknown/generic`.
  The safer route is direct-passthrough, plain-only, because these developer
  endpoints do not need local DPI desync or Geph.
- 2026-07-09: Steam Store's original geo-exit canary only proved that Geph could
  open a SOCKS/TLS stream. It now performs a small HTTPS GET for `/` and requires
  a minimum payload so "page shell starts, then stalls" is visible to autonomous
  health instead of requiring manual browser testing.
- 2026-07-10: Browser symptoms where the main page loads but some subresources
  stall exposed that an exact host can be incorrectly learned as geo-exit.
  This remediation was superseded on 2026-07-13: generic hosts no longer learn
  Geph at all, so the failure class cannot recur from a stale auto-Geph entry.
- 2026-07-10: After wake, route canaries can run before Geph/DNS are fully back.
  If `geph_up` arrives while that wake check is still running, the force cooldown
  used to drop the recovery recheck and leave the tray in `needs attention` until
  the next periodic run. Forced recovery triggers now queue a short pending rerun
  and preserve the original reason.
- 2026-07-10: `darkware-zapret` was simultaneously active through root anchor
  `zapret`, nested `zapret-v4`, and `tpws` on `127.0.0.1:988`. Its root anchor
  precedes `com.apple/*`, so PF's first matching `rdr` sent all real HTTPS there
  while Slipstream's internal Discord canaries still reported healthy. Discord
  updater then failed TLS with macOS error `-9806`; stopping only Darkware's
  runtime moved connections to Slipstream `:1080`, completed the update check in
  about six seconds, and reached Gateway `READY`. This is an interceptor
  ownership conflict, not a reason to route Discord through Geph.
- SonicDPI detects likely forged inbound TCP RST packets by learning a target
  flow's baseline server TTL and dropping early RSTs with a large TTL delta.
  This is useful research for packet-level adapters, but it cannot be copied
  into the current macOS pf/TCP transparent-proxy layer.
- SonicDPI has a TCP MSS clamp strategy for Cloudflare-fronted Discord where
  mid-stream classifiers reset update/download flows after the initial TLS
  handshake. It rewrites outbound SYN MSS and carries a throughput cost, so it
  is future packet-adapter research only and must be gated to verified target
  IPs if adopted.
- SonicDPI covers Discord voice UDP ranges `19294-19344` and `50000-50100`.
  That depends on packet-level filtering. It should not be copied into
  Slipstream as a broad pf redirect.
- SonicDPI's QUIC fake Initial and Discord voice fake payloads are randomized.
  This is useful future research only if Slipstream starts touching those
  packet classes directly.
- SonicDPI contains a macOS Network Extension prototype around
  `NEFilterPacketProvider`, with Rust packet logic behind a Swift System
  Extension harness. That confirms the right long-term Apple path for
  per-packet UDP/voice handling. It is not a small change to the current pf/TCP
  daemon.

## Unblock-Pro Findings

- The useful connectivity probe is a real Discord Gateway WebSocket handshake
  against `gateway.discord.gg`. Slipstream already has an equivalent payload
  canary.
- The Discord Gateway WebSocket canary now generates a fresh
  `Sec-WebSocket-Key` for every probe, so it behaves like a real handshake
  rather than replaying a static sample nonce.
- Unblock-Pro avoids false positives by requiring both service shell and
  delivery endpoints: YouTube web plus `redirector.googlevideo.com`; Discord
  API plus CDN; and a real Gateway WebSocket upgrade. This is a good canary
  structure for Slipstream's route health because a homepage or thumbnail can
  work while playback or app login still fails.
- Slipstream now keeps per-check canary health in `canaries.checks` and reduces
  it into the backward-compatible group-level `route_health`. A passing
  `discord_cdn` canary no longer hides a failing `discord_gateway` canary.
- Discord local-bypass health now has separate API, Gateway WebSocket, CDN, and
  updater canaries, matching the endpoint split that Unblock-Pro used to avoid
  false positives.
- YouTube local-bypass health now splits the web shell canary from the
  `googlevideo`/redirector QUIC video-delivery canary.
- Flowseal-style rules include Discord voice UDP ranges and `discord.media`
  alternate TCP ports `2053,2083,2087,2096,8443`. These are useful references,
  but should only be used with host/IP evidence. No global alternate-port
  capture.
- Unblock-Pro tries a remembered last-working strategy first and then a fixed
  Flowseal priority order. Slipstream can use a private route-health cache for
  ordering autonomous checks, but should not expose or require a manual strategy
  picker.
- Unblock-Pro pins a Flowseal release, records a bundle checksum, and tests the
  generated strategy snapshot. That is the right shape for any future
  remote-policy import: signed or checksummed data plus fixtures, not live
  execution of unreviewed scripts.
- Unblock-Pro also ships broad exclusion lists for banks, government sites,
  games, stores, and local/private networks. Treat this as a warning that
  bypass rules need direct-passthrough regression tests; the exact lists should
  not be copied without evidence.
- `safe-copy` and binary-format checks are useful for release/install hygiene:
  retry locked files, skip identical files, and validate Mach-O headers before
  installing local binaries.
- Slipstream now validates that the bundled daemon is an executable Mach-O before
  asking launchd to install it, and reports the validation result in diagnostic
  snapshots.
- Frozen daemon and vendored proxy installs now copy into a temporary path before
  swapping into `/usr/local/slipstream`, and script installs skip identical files
  while replacing changed files atomically.
- GitHub mirror URL fallback could help updater reliability, but only as an
  app-owned download fallback. It must not mutate global proxy, DNS, or VPN
  settings.
- Unblock-Pro's macOS global UDP block writes pf rules for `udp/443`,
  `19294:19344`, and `50000:50100`. Do not copy this. It conflicts with
  Slipstream's invariant that QUIC/UDP must stay open unless a narrow,
  evidence-backed host/IP rule exists.
- Do not copy Unblock-Pro's `/etc/hosts`, system DNS, or system proxy mutation
  behavior into Slipstream.
- Do not copy its static `/etc/hosts` fallback for Discord voice or Telegram:
  stale IPs can create worse failures than the original DPI block, and this
  violates Slipstream's rule that external DNS/hosts state is read-only.
- Neither SonicDPI nor Unblock-Pro uses `xbox-dns.ru` directly in the inspected
  code. If users configure it at the OS/router level, Slipstream treats that
  setting like other external DNS state: report it in diagnostics if relevant,
  but never enable, replace, or restore it automatically. This does not preclude
  Slipstream's separate exact-host DoH fallback, which does not read or modify
  the user's resolver configuration.

## Darkware Zapret Findings

- The pleasant menu is a SwiftUI `MenuBarExtra` with `.menuBarExtraStyle(.window)`,
  a fixed-width material popover, a title row, a large toggle, one status row,
  compact picker rows, and icon-only footer actions with tooltips.
- This is a useful reference for Slipstream's future tray diagnostics: a calm
  compact popover can show "working", "needs attention", and a small details
  action without stretching the native menu line.
- Do not copy the visible engine/strategy picker as the main workflow.
  Slipstream should keep strategy selection autonomous and evidence-driven.
- Darkware's `tpws` path is a transparent TCP proxy. Its `ciadpi` path uses a
  system SOCKS proxy for TCP and UDP. The system SOCKS mutation is not suitable
  for Slipstream because external proxy/PAC/VPN state is user-owned.
- Do not copy the installer sudoers pattern that grants `NOPASSWD` for a service
  control script. Slipstream should keep privilege boundaries tighter and auditable.
- The bruteforce helper is useful as a diagnostic pattern: start a temporary
  local proxy, try candidate strategies with real endpoint requests, then record
  winners. Slipstream can adapt that as a headless re-sweep after local-bypass
  failures, not as a manual picker.

## Agent Tooling Findings

- `context-mode@context-mode` is installed and its doctor passes for Codex hooks,
  MCP server startup, SQLite/FTS5, and plugin registration. It required using the
  bundled Codex Node runtime because the system Node was too old for the plugin.
- `superpowers@openai-curated` is installed and enabled. It is a process-skill
  bundle for planning, debugging, verification, and branch finishing. It should
  remain agent-side tooling, not a Slipstream dependency.
- `affaan-m/ECC` was inspected but not installed. The repo's own Codex plugin
  notes describe the current Codex plugin path as fragile, and the skill bundle
  is too broad for this project without a focused need.
- `ruvnet/ruflo` was inspected but not installed. It brings a large meta-harness,
  swarms, MCP behavior, hooks, and daemon-style features. Useful ideas are ADRs,
  health checks, witness manifests, and tool-description audits; the harness is
  too much global behavior for Slipstream right now.

## Steam Store Findings

- Runtime status on 2026-07-09 showed Slipstream active, pf applied, system proxy
  off, `xbox_dns` detected as external DNS, and existing route-health groups OK.
- Direct endpoint probes showed `store.steampowered.com` returning HTTP 200 but
  stalling while transferring the page body: about 13 KB in 25 seconds. The same
  URL through Slipstream's bundled Geph SOCKS on `127.0.0.1:9954` transferred
  about 1.37 MB in about 2 seconds.
- Steam's own logs showed WebSocket CM attempts timing out before a later
  successful UDP connection. Keep CM/gaming/download paths separate from the
  Store web fix.
- Slipstream now treats the Steam Store web family as `steam_store`/`geo_exit`:
  `steampowered.com`, `steamcommunity.com`, `steamstatic.com`,
  `steamusercontent.com`, and the narrow Steam-owned Akamai hostnames
  `steamcdn-a.akamaihd.net` and `steamcommunity-a.akamaihd.net`.
- Steam Store skips Smart DNS even when `xbox-dns.ru` is active because the
  observed failure was an application-data stall on the direct path, not just
  DNS poisoning. Runtime uses the bundled Geph tunnel for this group.
- Do not route `steamserver.net`, Steam CM, game traffic, or broad Akamai/Fastly
  hostnames through Geph without endpoint-level evidence.

## Unknown-Host Local Recovery

- Generic local stalls never learn `geo_exit`: a foreign tunnel working for a
  host is not evidence that the host rejects Russian IPs.
- An unknown host may receive one exact, local retry through a Slipstream-issued
  Xbox DNS query. This does not inspect or alter the system resolver and does not
  select Geph.
- Legacy `/var/run/slipstream-autogeph.json` entries are discarded on daemon
  start. The compatibility status field remains disabled for one transition
  release so older tray clients can read it safely.
- Google and Spotify families that are known to work natively use explicit
  `direct_first` policy: plain TLS is always first, bounded local desync is the
  only fallback, and Geph is excluded. Discord and YouTube/googlevideo remain
  independent `local_bypass` routes.
- YouTube web-shell probing is warning-only; the hard YouTube health signal is
  the `youtube_video`/googlevideo path because browsers can reach the web shell
  through IPv6/QUIC while daemon-side IPv4/TCP probes are noisy.
- New foreign-exit routes require explicit, reviewed policy evidence. Static
  policy is preferred when a service class is well understood and has multiple
  endpoint families.

## Runtime Local-Bypass Recheck

- Periodic canaries were already able to clear stale local-bypass strategy
  cache and re-sweep candidates, but runtime connection failures could stay
  invisible until the next scheduled canary.
- Slipstream now reports full runtime local-bypass strategy failures into route
  health, clears only the affected local-bypass route group's strategy cache,
  and force-schedules route canaries with the existing cooldown.
- The same failure also schedules a private exact-host re-sweep. It tries only
  the host's allowed local-bypass fake/desync strategies, caches the first
  working strategy, and then clears that host's negative cache. The scheduler
  is deduplicated and does not expose a visited-host history in status.
- Runtime success marks the affected local-bypass group healthy. Discord and
  YouTube/googlevideo remain local-bypass only; this path never promotes them
  to Geph.

## Explicit Route Policy Tables

- Static direct/local-bypass/geo-exit routing now uses `ROUTE_POLICY_TABLE`,
  `GEO_EXIT_POLICY_TABLE`, and `IP_ATTEMPT_LIMIT_BY_ROUTE` instead of embedding
  every group decision directly in `route_policy`.
- This does not change runtime behavior. Discord and YouTube/googlevideo remain
  fake-only local-bypass groups; Telegram stays direct; OpenAI/Anthropic/Steam
  Store stay geo-exit where listed.
- The shape is intentionally close to a future signed policy payload while
  keeping the current source-controlled policy as the only active authority.
- `scripts/make_route_policy_bundle.py` can turn a reviewed manifest or the
  current bundled manifest into a signed JSON bundle and matching public-key map
  for release hosting. It also verifies generated bundles against the key map.
  The daemon verifier accepts legacy bundles without a hash, but any provided
  `sha256` must match the canonical manifest hash.
- The same helper can generate a raw Ed25519 release keypair. Private keys are
  created with `0600` permissions and existing key files are not overwritten.
  Real production private keys must stay outside git.
- Trusted public keys can be embedded in code, bundled as `route-policy-keys.json`
  next to the frozen daemon, or overridden from Slipstream-owned state under
  `/var/db/slipstream`. The repo does not contain real production keys.
- Remote policy fetch can read either a direct signed bundle URL or a stable
  channel index. Channel indexes use `kind: slipstream.route_policy_channel`,
  `schema: 1`, `bundle_url`, and `sha256`; the bundle payload hash is checked
  before signature verification and health gates.

## Daemon-Owned Geph Recovery

- The recovery reducer already produced `restart_owned_geph` after repeated
  post-wake failures across multiple geo-exit hosts, but the action previously
  stopped at a status hint. A running tray was still required to perform any
  live-process restart.
- The Geph launcher now records its numeric user ID together with PID,
  executable, config, and LaunchAgent label. The daemon accepts the claim only
  when that ID also owns the claim file and the current listener still matches
  the recorded process identity.
- Recovery pauses only `com.apple/slipstream`, waits for the aggregate active
  Geph-session count to reach zero, and calls `launchctl kickstart -k` for the
  exact `gui/<uid>/dev.slipstream.geph` target. LaunchAgent `KeepAlive` continues
  to handle ordinary process death.
- A busy tunnel defers the action. A missing or mismatched claim, unknown
  listener, external Geph, or unexpected label produces no signal and no PF,
  DNS, proxy, PAC, or VPN mutation.

## 2026-08-13 macOS P0 failure-class investigation

The installed `v0.1.9-preview.22` was transport-healthy but did not satisfy the
user-visible product contract. Four examples exposed reusable failure classes,
not a need for per-domain exceptions:

- Safari showed an HTTPS downgrade warning for reviewed `xpersonatoy.com` after
  the required Geph path lost its first payload and direct fallback was allowed.
- `app.aikido.dev` stayed pending, showing that a synthetic navigation was not
  equivalent to the user's original relay.
- `weather.com` returned a complete regional-denial document, which transport
  completion alone classifies as success.
- `capacitorjs.com` returned a complete edge-security denial. This may authorize
  nothing unless an independent owned-Geph comparison returns a complete usable
  non-denial response; ordinary 403/429/login/CAPTCHA responses remain inert.

The same workstation log contained 271 browser-worker launches and 184 GUI
Chrome processes. Admission was based on generic TLS idle, so background
connections could launch ordinary Chrome even while the Mac was idle. The
production headed-Chrome decision is therefore superseded. The replacement is
an app-bundled, SHA-pinned local headless-shell runtime with no LaunchServices,
Chrome profile, extension, Developer Mode, Web Store, or cloud dependency.

Status observations also separated process health from display freshness. One
status snapshot gap lasted 51 seconds while the daemon PID and listener stayed
alive; the tray's 15-second stale cutoff mapped that delay directly to `Off`.
`Off` must be reserved for confirmed service absence, while slow health work is
reported as restoring/updating and heartbeat publication remains independent.

`contracts/route-preflight-v1.json` now freezes the language-neutral exact-host
preflight request/outcome boundary used by both Python and Rust. It carries
bounded route candidates and fixed outcomes, never page text, path, cookies,
Ray ID, or arbitrary browser failure strings.

## Transfer Backlog

Safe candidates:

- Keep policy tests for the broad Discord family and every Discord host on
  `local_bypass`.
- Add narrow YouTube-family policy coverage for `youtu.be` and `ggpht.com`.
  Broader Google domains such as `googleapis.com` and `googleusercontent.com`
  need observed evidence before they join local bypass.
- Continue adding service-class canaries only when there is evidence that a
  separate endpoint class can fail independently.
- Continue refining read-only DNS diagnostics only from evidence; keep resolver
  settings immutable.
- Keep tuning autonomous strategy scoring from real logs; do not expose a manual
  strategy picker in the tray.
- Consider a compact tray diagnostic popover inspired by Darkware's layout, but
  keep Slipstream's native-menu simplicity and autonomous routing model.
- Keep Steam Store geo-exit narrow; add direct-passthrough diagnostics before
  widening Steam CM, game, or download routing.
- For future packet adapters, evaluate MSS clamp only for verified
  Cloudflare-fronted Discord update/download flows.
- Watch reinstall logs for any remaining locked-file or permission edge cases.
- Add app-owned GitHub download mirror fallback only behind checksum/signature
  validation.
- Define production signing-key storage and release-channel hosting for signed
  route-policy bundles before enabling remote fetch for users.
- Keep external DNS, VPN, PAC, and proxy settings read-only: detect and warn,
  never rewrite.

Unsafe candidates:

- Routing Discord or YouTube through Geph.
- Global QUIC/UDP blocking.
- Blocking `udp/443`, `19294-19344`, or `50000-50100` globally to force a
  fallback path.
- Global alternate-port capture without verified host/IP ownership.
- Mutating `/etc/hosts`.
- Rewriting system DNS, system proxy, PAC, or external VPN configuration.
- Auto-configuring third-party DNS such as `xbox-dns.ru`.
- Auto-configuring system SOCKS proxy to support an engine.
- Granting broad `NOPASSWD` sudoers entries for service control.
- Adding Steam CM/game/download traffic to Geph or local bypass without
  endpoint-level evidence.
- Global MSS clamp or MSS clamp on broad Cloudflare/Google traffic.
- Importing upstream strategy scripts without a pinned, verified, and reviewed
  policy bundle.

### 2026-10-30 — follow-up connection ownership review

PR426 review identified two additional cancellation windows: completed dialer
results were held behind unrelated pending cleanup, and COMMAND_CANCEL removed
its stream before its cancellable wait_closed finished. The same second pattern
existed in cancelled/duplicate outcomes during harvesting. Five deterministic
old-code failures now pass: shutdown harvests and closes each result promptly,
and one shielded close helper retains ownership through cancellation. The winner
transfer and no-second-cancel guard remain intact, with no new deadline. Sixteen
adapter and six caller tests passed; independent review recorded the exact hashes
in `output/continuation-20261030/connection-race-review/`.

The parser's malformed-chunk controls now assert both not-complete and
not-incomplete for EOF/timeout; all eleven focused tests pass, without another
production parser change. The runtime-review Popen audit has no concrete command
injection path in its two current callers: fixed argv lists with shell disabled,
a validated private executable path, fixed flags and synthetic HTML. No scanner
suppression was added. Full boundary review: `output/continuation-20261030/pr426-review/`.


### Chromium 158 review and audit policy maintenance, 2026-11-19

The fresh application audit in PR479 stopped because the Chromium 156 integrity
review expired November13. The official Chrome for Testing catalogs now select
Stable158.0.8127.36, revision1727472. Evidence-only PR480 run44481148015/1 checked
that exact mac-arm64 object on a disposable hosted Mac: generation1794441107973562,
105057133bytes, archive SHA256
`c24d40a3786322ff3a5e3ac6eed162226cbaf07ebe468715407827226b0f8897`.
Its extracted executable SHA256 is
`aadfb5b2866e701a4c7ca79077250c8bc8276f8e28a64bce5f91d1bf899511b7`.
The archive hash belongs in SOURCE, the runtime archive identity constant and
the generic SBOM policy; the executable hash remains a separate manifest check.

Actual PR merge6ab674d1358a1e264755c0bb68e6628e1218b059 matched head0e1d59dc9's
tree. The exact job, upload action, artifact14509155049, 9156-byte ZIP digest and
all11JSON reports were authenticated before adopting these pins. Root rehashed
22retained files,7source blobs and3independent official metadata snapshots.
Receipt: `output/continuation-20261119/chromium158/hosted-review/verification.json`,
SHAe1c8ed9cb6613096894ba310dd079f96085c2104350a44f8c376ca7339991aea.

Version output, local script-mutated DOM with the sandbox enabled, owned-process
exit and temporary archive/profile cleanup passed. Three CVDisplayLink errors
were present in stderr; successful synthetic DOM execution does not establish
real graphical browser or arbitrary-site behavior. Fresh checksum-verified OSV
Scanner2.3.8 still reports this exact generic package with an empty ecosystem.
Mapping remains unsupported: no findings is not vulnerability clearance. The
new artifact-integrity review is bounded through December3, following the existing
14-day interval. Scanner findings, expired review or identity drift still refuse.
No runtime archive or browser was downloaded or executed on the user's Mac.

Separately, the current [GitHub advisory](https://github.com/advisories/GHSA-qwgh-2vcv-g2f7)
and [OSV record](https://osv.dev/vulnerability/GHSA-qwgh-2vcv-g2f7) now identify
block-buffer>=0.11.0,<0.12.1, excluding the application's exact0.10.4. Both registry
and advisory spelling queries for0.10.4 returned empty results; the0.11.0 positive
control returned this advisory. The retained crate still matches Cargo.lock's
`3078c7629b62d3f0439517fa394996acacc5cbc91c5a20d8c658e77abd503a71`;
source review again found a separate private cursor and no ReadBuffer. The expired
application exception is removed rather than renewed. This is a conclusion about
this advisory and this exact crate only; the full current audit remains required.
Evidence: `output/continuation-20261119/admin-fixture/pr479/block-buffer-review/`,
review SHAd643d2d45423567c325be3d4d55ee96bfb43e0820e001f1bebca8b2cf77c2cd9.

New Clippy1.100 also rejects the unchanged verbose boolean return in
signal_uninstall_ready. Returning result.is_ok() preserves both the successful
and failed write/link results and keeps temporary-file cleanup in the same place;
no warning is suppressed. Neither maintenance change establishes the cause of
previous network interruptions. Published .35 payloads and accepted historical
evidence stay unchanged; a new product candidate needs its affected checks.

### Quinn lockfile findings after the Chromium refresh, 2026-11-19

PR480 audit44482432841/1 at head82591e09 reached the current package audit after
the expired Chromium policy was resolved. Its authenticated report contains
three blocking findings (367 scanned packages, one integrity-only package,
eight informational findings, no accepted exceptions). Exact checkout was
c9440fe03a25550323c26a296c893bd4667c2d0b. The 39,537-byte artifact14508578990,
upload digest, report/SBOM and source inputs were checked; root rehashed31retained
and4source files. This workflow emits no report attestation. It retains the
evaluated report and SBOM, not the full raw scanner result; the official RustSec
alias records were fetched separately and bound to their GHSA identifiers.

| Locked package | Confirmed advisory | Fixed version on the same branch |
|---|---|---|
| quinn-proto0.11.18 | [RUSTSEC-2026-0523 / GHSA-53rm-773f-4q8c](https://rustsec.org/advisories/RUSTSEC-2026-0523.html) | 0.11.19 |
| quinn-proto0.11.18 | [RUSTSEC-2026-0524 / GHSA-wppq-2f6r-wfvm](https://rustsec.org/advisories/RUSTSEC-2026-0524.html) | 0.11.19 |
| quinn-udp0.5.15 | [RUSTSEC-2026-0538 / GHSA-6pp4-4cxf-xf88](https://rustsec.org/advisories/RUSTSEC-2026-0538.html) | 0.5.16 |

The lockfile contains two paths to reqwest0.12.28: directly from Slipstream and
through tauri-plugin-updater2.9.0. Both reach quinn0.11.11 and these two crates.
The exact cached Quinn manifest requires proto0.11.15 and udp0.5, admitting both
fixed patch versions. Reqwest declares Quinn optional under HTTP/3; Slipstream's
direct reqwest features are json, stream and rustls-tls with defaults disabled.
This establishes lockfile exposure and a compatible repair, not actual runtime
reachability, exploitation or a cause of the user's previous connection failures.
No not-affected exception is proposed. The narrow repair must preserve the other
lockfile package records and pass the fresh required dependency/build checks.

Evidence: `output/continuation-20261119/chromium158/pr480-final/dependency-findings/`;
findings SHA644ad48ccd73a5a6214ad0be5cccc05417fd361b2cb4401bb23ba265d2beeee4,
artifact-authentication SHAeb10e0a7017e99ffaa63c5d624d1a78a1e89ec9cd178c77798445655bf31c54f.

The two precise offline Cargo updates initially also reassigned eleven unrelated
dependency edges to older already-locked versions. Each original edge was checked
against its exact registry requirements before preserving it. The final delta is
only the two package versions/checksums; all dependency edges and other package
records remain unchanged. Full `cargo metadata --locked --offline` for
aarch64-apple-darwin then succeeded without altering the lock. This resolves the
macOS graph without building or running the application; hosted tests/audit remain
required. Final lock SHA
`a980474139e2cdccf24892e2c446d6c71b1e114150f754cc6bcc1ec930b0e87b`.
Independent review confirmed the delta; root rehashed12evidence files,2source
files and both cached crate archives, then compared the complete548-record lock
structure after normalizing only the two version/checksum pairs. Fix receipt
SHAe8853923b2248d9fabd825b9ab5762105f45202da132b4c1927706bc9f4eec54:
`/Users/aiwaki/.codex/state/plugins/codex-security/scans/slipstream-codebase-audit-20260905/artifacts-aa4fe8ddf717bfdd85f05c189d5fdd54f1676d9b2f0b4e75600590cb71c856be/artifacts/20261119-pr480-quinn-fix/verification.json`.

PR480 review also identified missing negative tests for the independent Stable
catalog. The production helper already rejected mismatched Stable version,
revision and archive URL; the new test exercises each while leaving the separate
version endpoint and object metadata valid. Three selected tests pass with zero
forbidden calls and unchanged production helper. Receipt:
`output/continuation-20261119/chromium158/stable-catalog-drift/verification.json`,
SHAd32afa7b60d2eca6b152d53b53328c0cc43d25bfae386755ad74246f5ddb166c.
