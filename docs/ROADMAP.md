# Roadmap

Roadmap is informational and not a release promise. Each milestone lands as a
small PR with tests and matching documentation.

<a id="windows-voice-plan"></a>
## Windows · От работающих картинок до звонков и стримов

16 декабря 2026 года. [Что есть в zapret и чего не хватает Slipstream](ROUTING_RESEARCH.md#windows-zapret-map).
План для физического ПК x64. Регион звонка, провайдер и сеть остаются
прежними. Discord и YouTube работают локально. Для запуска целевой
сборки не нужны внешний zapret, Mac, Geph или папка с профилями.

**Цель первого этапа** — отличить попытку голосового соединения от
фоновых сокетов и установить, приходят ли ответы на том интерфейсе,
который использует Discord. Затем проверяем, какое допустимое действие возвращает
ответ. Завершение каждого этапа требует его собственного результата.

<a id="windows-reuse"></a>
### Что переиспользуем

**Правило для каждой задачи.** Сначала проверить код Slipstream и
стабильные библиотеки. Если готовый компонент проходит наши сценарии,
используем его. Для нового модуля в PR нужен конкретный пример, с которым
готовые средства не справились. Сравниваем также нагрузку в простое и под
параллельными звонком и загрузками, задержку, очистку после сбоя, поддержку
целевой архитектуры, сопровождение и условия распространения.

| Задача | Основа | Дописать в Slipstream |
|---|---|---|
| Сеть Windows | Подписанные [Wintun](https://www.wintun.net/) и [WinDivert](https://reqrypt.org/windivert.html), уже используемые в проекте. Существующие [загрузка DLL и отмена операций](../crates/slipstream-windows-adapter/src/bin/system/media_engine/observe.rs), [контроль драйвера](../crates/slipstream-windows-adapter/src/bin/system/media_engine/owner.rs). | Отделить общие функции работы с драйвером от проверки конкретного TCP-сеанса. Согласовать срок жизни наблюдения и коротких операций. Новый драйвер или второй владелец не нужны. |
| Установление владельца | Windows IP Helper через уже подключённый `windows-sys`, [существующая работа с процессами](../crates/slipstream-windows-adapter/src/bin/preview/owner.rs) и [проверка издателя](../crates/slipstream-windows-adapter/src/packet_adapter/windows.rs). Сверить с [реализацией zapret2 v1.0.9](https://github.com/bol-van/zapret2/blob/v1.0.9/nfq2/applist.c). | Общая проверка цепочки и времени жизни в программах запуска и системной маршрутизации. Одинаковое имя процесса недостаточно. Не перечислять все процессы на каждый пакет. |
| Форматы пакетов | [smoltcp](../crates/slipstream-windows-adapter/src/bin/system/stack.rs) уже разбирает IP, TCP и UDP. [Код Discovery](../crates/slipstream-windows-adapter/src/bin/system/datagrams.rs) знает формат Discord. Для STUN первым проверить [готовый разбор заголовка](https://docs.rs/stun-types/2.0.4/stun_types/message/struct.MessageHeader.html). | Общий результат разбора для тестов и адаптера. Не добавлять полный WebRTC-клиент. Discord сам управляет звонком. |
| Стратегии и обучение | [Политика](../crates/slipstream-core/src/routing_policy.rs), [ограничение повторов](../crates/slipstream-core/src/route_circuit.rs), [ограниченный реестр](../crates/slipstream-core/src/route_circuit_registry.rs), [восстановление](../crates/slipstream-core/src/routing_recovery.rs), [история TLS](../crates/slipstream-windows-adapter/src/bin/preview/adaptive.rs). Для сравнения — [оркестрация zapret2](https://github.com/bol-van/zapret2/blob/v1.0.9/lua/zapret-auto.lua). | Подключить существующие решения через адаптер событий. Отдельная область состояния для голосового UDP. Не подставлять выдуманное имя узла и не создавать параллельный движок обучения. |
| Проверка | [Сценарии UDP](../crates/slipstream-windows-adapter/src/bin/system/stack/tests.rs), [тест STUN](../scripts/windows-preview/system-smoke.ps1), [сводка клиента](../scripts/windows-preview/select_discord_voice.ps1), [примеры macOS](../spike/test_primes.py). | Дополнить теми случаями, которые не охвачены. Сверить ожидания форматов на двух платформах. Учитывать отзыв участников отдельно от показаний программы. |

**Проверка зависимостей до подключения.** В [Cargo.toml](../crates/slipstream-windows-adapter/Cargo.toml)
адаптера заявлен Rust 1.85. По манифестам [stun-types 2.0.5](https://docs.rs/crate/stun-types/2.0.5/source/Cargo.toml)
требует Rust 1.87, [2.0.4](https://docs.rs/crate/stun-types/2.0.4/source/Cargo.toml)
заявляет 1.77. Сравнить 2.0.4 с [stun-rs](https://docs.rs/stun-rs/0.1.11/stun_rs/)
и [stun_codec](https://docs.rs/stun_codec/0.4.0/stun_codec/) на одних
[контрольных сообщениях RFC 5769](https://www.rfc-editor.org/rfc/rfc5769),
обрезанных данных и сообщениях Discord другого формата. Проверить дерево
зависимостей, исправления в новых версиях и сборку x64 с минимальным
компилятором. Версию пока не закрепляли.

**Что брать из zapret2.** За основу сравнения берём v1.0.9. Сначала
проверяем возможность прямого использования подходящих модулей и тестов.
В [сборке для Windows](https://github.com/bol-van/zapret2/blob/v1.0.9/nfq2/Makefile#L150-L171)
цель Cygwin выпускает исполняемую программу. Готовой встраиваемой
библиотеки с теми же возможностями в этой поставке нет. Запуск второго
движка нарушил бы требование самостоятельной работы. Где готовая функция
зависит от всего процесса, берём её правила и контрольные примеры,
а реализацию адаптируем к уже работающему компоненту Slipstream.

При переносе кода фиксируем версию, источник, лицензионные уведомления
и тесты поведения. Пример —
[существующая адаптация TLS](../crates/slipstream-windows-adapter/src/bin/system/media_engine/flight.rs) с
[уведомлением](../crates/slipstream-windows-adapter/src/bin/system/media_engine/zapret-LICENSE.txt).
Правила поставки драйверов проверять отдельно. Поддержка сценариев Lua
в zapret2 не требует встраивать интерпретатор в Slipstream.

### Сначала звонок

| Шаг | Что меняем | Что должно получиться |
|---|---|---|
| 1. Владелец потока | В [модуле запуска](../crates/slipstream-windows-adapter/src/bin/system/media_engine/owner.rs) привязать сокеты к конкретному запуску подписанного Discord и его живым дочерним процессам. Проверять время создания процесса и сокета, прекращать привязку при выходе. | При повторении на x64 установлена принадлежность обоих сокетов из сценария [209](ROUTING_RESEARCH.md#x64-voice-209). Другой процесс с тем же именем, общий порт, повторный PID, выход родителя и устаревшие сведения не дают права на действие. |
| 2. Реальный путь UDP | В [системном адаптере](../crates/slipstream-windows-adapter/src/bin/system/runtime.rs) сопоставить события Windows о потоке и владельце с обменом на физическом интерфейсе. Первый вариант работает только на чтение. Отдельно отметить, прошёл ли поток через Wintun. Учесть, что [владелец драйвера](../crates/slipstream-windows-adapter/src/bin/system/media_engine/owner.rs) сейчас ограничен 45 секундами. | При живой попытке на прежнем регионе видны направление и стадия обмена. При неизвестном владельце поток остаётся без изменений. Одновременная загрузка стикеров не прерывается. Нет второго конкурирующего владельца драйвера. |
| 3. Стадия подключения | Вынести распознавание из [очереди UDP](../crates/slipstream-windows-adapter/src/bin/system/datagrams.rs) в общий проверяемый модуль. Различать запрос, совпавший ответ, STUN, неизвестный формат, тайм-аут и состоявшуюся сессию. Поздний ответ от прошлой попытки не засчитывать новой. | На локальном стенде проходят корректный обмен, потеря, задержка, дубликат, неверный ответ, два потока одновременно и тишина. На ПК известно, какой вид обмена завис. Если формат неизвестен, остановиться до выяснения. |
| 4. Первый способ восстановления | Сопоставить наблюдаемый сценарий с [ограничением на UDP](DECISIONS.md#windows-preview-udp-discovery). Выделить интерфейс стратегии начала сеанса. Сравнить обычный путь с первым разрешённым самостоятельным вариантом на следующей попытке клиента. | В нескольких сравнимых сериях с изменённым порядком вариантов зарегистрирован ответ на запрос и успешное завершение установки сокета. Если ответов по-прежнему нет, вариант не продвигать. |
| 5. Проверка звонка | Проверить вход с первого раза, речь в обе стороны, минуту тишины, возобновление речи и повторный вход. Отдельно проверить подключение второго медиапотока. | На физическом ПК три последовательных входа без ручной смены региона. После паузы участники слышат друг друга без переподключения. Во время просмотра чужого стрима изображение движется минимум минуту и голос сохраняется. Звук и видео получают отдельные итоги. |

**Открытый вопрос шага 4.** В Windows сейчас разрешена однократная
смена локального сокета при повторе от клиента. Реальный Discord уже
менял порты без успеха. У Flowseal есть отдельное действие с дополнительными
датаграммами. Действующее решение проекта его исключает. Сначала
устанавливаем по шагам 1–3, какой обмен действительно идёт, и проверяем,
есть ли потери внутри Slipstream. Если есть — исправляем доставку настоящих
пакетов и проверяем её на том же направлении. Если пакеты уходят напрямую
и ответов нет, потребуется отдельное техническое решение о допустимом
методе восстановления, границах его применения и откате. Пока метод
не подтверждён, голос остаётся экспериментальным. Подбор из одного
неработающего варианта результата не даст.

### Затем автоматический подбор и поставка

| Шаг | Реализация | Условие готовности |
|---|---|---|
| 6. Автоматический выбор | В [общем ядре](../crates/slipstream-core/src/) разделить разрешение, доступные возможности ОС, выбор варианта и оценку результата. Один вариант на новую попытку. Исключить повторы одинаковых действий из разных профилей. | При двух независимо проверенных вариантах отказ первого переводит следующую попытку на второй. Успех закрепляется только в своей сети и на своей стадии. Нет бесконечной ротации. Уже работающий звонок сохраняет выбранный путь. |
| 7. Защита от ложного успеха | Учитывать исходы отдельно для TLS, загрузки медиа, голосового управления, установления UDP и стабильности потока. Ограничить срок и размер истории. При смене сети или версии стратегии сбрасывать устаревшие предпочтения. | HTTP 200 с обрезанным файлом, WebSocket Ready без UDP, исходящие пакеты без ответов и фоновый STUN не засчитываются как успех соответствующего сценария. Один неудачный адрес не меняет правила всего сервиса. |
| 8. Остальные сайты и видео | Сохранить отбор по полному ответу в [медиадвижке](../crates/slipstream-windows-adapter/src/bin/system/media_engine.rs). Проверить открытие страниц с CSS, изображениями и скриптами. Для YouTube отдельно проверить QUIC, запуск, перемотку и продолжение просмотра. | Стикер приходит целиком, новые картинки и анимация видны в Discord. Несколько вкладок, фоновое видео и игра не мешают звонку. Нет глобальной блокировки UDP/443. |
| 9. Один Windows-клиент | Объединить проверенные возможности в установщике. Привилегированная часть владеет только своими ресурсами, Discord работает с правами пользователя. Показать состояния «управление подключено», «нет ответа UDP», «есть двусторонний обмен», «результат неизвестен». | Проверены чистая установка, перезагрузка, сон, смена сети, обновление, отказ при конфликте, аварийное завершение, выход и удаление. Чужие службы, DNS, настройки прокси и маршруты не изменены. Не остаётся процессов или ресурсов Slipstream. |
| 10. Расширение | Отдельно проверить IPv6 и Windows ARM64. Общую логику выбора и тестовые примеры использовать на остальных ОС с их собственными адаптерами. | Отсутствующая возможность выключается явно. Тест x64 не выдаётся за проверку другой платформы. |

**Что оставляем за рамками первой версии.** Запуск `winws` и `winws2`,
исполнение сторонних сценариев от администратора, импорт готовых
списков, изменение hosts, очистку профилей приложений и установку
служб поверх чужих. Роутерные сценарии, серверный режим, произвольные
фильтры и поддержка дополнительных протоколов требуют отдельной задачи.

**Как фиксировать результат.** Для каждой проверки достаточно версии,
режима, длительности, числа попыток и ответов, исхода в клиенте и итога
очистки. Отмечаем, совпал ли сервер между сериями. Смена адреса самим
Discord возможна даже при неизменном регионе. Такие серии учитываем
отдельно. Не сохраняем содержимое пакетов, речь, переписку, идентификаторы
каналов или параметры входа.

<a id="windows-discord-media"></a>
## Windows · Как восстановить загрузку медиа в Discord

**Цель** — установить один Slipstream на Windows и открыть Discord на той же
линии. Картинки и анимированные стикеры должны появляться с первого раза,
включая повторное открытие канала. Для этого не нужны zapret, его списки,
отдельный Geph или Mac. Звонки и стримы проверяем отдельно после медиа.

**16 декабря, [Windows x64 на физическом ПК](ROUTING_RESEARCH.md#x64-desktop-176).**
Discord подключился. Без zapret и Geph система загрузила 17 файлов из 17,
включая анимированный стикер размером 471 047 байт. В двух чистых профилях
Edge через Browser Preview отобразились все 58 изображений. У каждой
анимации проверили 25 кадров. В [обычном Edge](ROUTING_RESEARCH.md#x64-desktop-174)
загрузились 13 изображений с одного сервера и ни одного из 16 с другого.

[В самом Discord](ROUTING_RESEARCH.md#x64-desktop-189) при обычном
запуске не загрузились стикер Scream и часть значков. При двух запусках
через `Open-Discord.cmd` появились картинка в канале, значки и анимация.
После повторного открытия канала загрузились все 12 стикеров Hammy Ham.
Пока это отдельная проверка на 90 секунд. Установщик остался прежним.

До включения в обычной версии нужно разобраться с обрывами соединений
и задержкой при удалении адаптера. Даже с закрытым Discord через 150 секунд
Windows ещё показывала отключённый адаптер без адреса и маршрутов. После
выхода процесса он исчез.

В [двух локальных тестах на ПК](ROUTING_RESEARCH.md#x64-media-voice-196)
обмен голосовыми пакетами возобновился после минуты тишины. Второй
поток продолжал получать данные без потерь. Звук в обе стороны и
изображение чужого стрима в Discord ещё предстоит проверить.

**14 декабря 2026 года, физический ПК x64.** [С 17:14 до 17:17](ROUTING_RESEARCH.md#x64-no-reference)
без активного zapret ни одна из десяти попыток не вернула весь стикер.
Прямое соединение дважды сбросилось во время TLS. Через Slipstream
загрузка четыре раза останавливалась на 23 590–24 576 байтах из 471 047.
В обоих направлениях сравнения результат повторился.

[При работающем zapret](ROUTING_RESEARCH.md#media-record-resume)
контроль получил файл целиком, а Slipstream остановился на 23 589 байтах.
Движок zapret обрабатывает сетевые
пакеты, а Slipstream меняет разбиение данных на записи TLS и передаёт их
в сокет. Как разбить поток на пакеты, решает Windows. При совместном
запуске Slipstream может изменить то, какое правило выберет zapret.
Причину обрыва при работе одного Slipstream ещё предстоит установить.
[Разбор исходников и замеры](ROUTING_RESEARCH.md#alt11-windows).

В новой сборке исправили один воспроизводимый обрыв. Раньше Slipstream
закрывал соединение, если пауза посреди записи TLS длилась 3,5 секунды.
На локальном сервере с TLS 1.3 после исправления дошёл весь стикер
(471 047 байт), контрольная сумма совпала. На физическом ПК
[в 16:30](ROUTING_RESEARCH.md#x64-both-orders) обе передачи через Slipstream
остановились примерно на 23,6 КБ даже с пятисекундным ожиданием.

[В 16:36](ROUTING_RESEARCH.md#x64-relay-isolation) сравнили три варианта
через один и тот же код передачи. Весь файл дважды дошёл только при
отправке исходной первой записи TLS целиком без паузы. С паузой передача
обрывалась ещё до HTTP. После остановки zapret оба варианта с исходной
записью оборвались во время TLS. Просто убрать паузу недостаточно.

**Что уже исключили как готовое решение.** В отдельном опыте в Parallels
на Windows ARM64 без zapret оставили имя сервера целиком. Загрузка
остановилась на 23 601 байте. Такое же число получили и в более раннем
тесте на физическом ПК x64. В двух парных проверках на ПК размер менялся.
Отдельная утилита [скачала стикер по частям](ROUTING_RESEARCH.md#windows-discord-explicit-image-save-2026-12-13),
но запросами внутри зашифрованного соединения управляет сам Discord.
Поэтому проверяем полный ответ на один запрос.

**В 18:16 на физическом x64** [проверили один адрес Discord через Wintun](ROUTING_RESEARCH.md#x64-wintun-media)
без zapret и Geph. Аватар загрузился за 363 мс, контрольная сумма совпала.
Стикер остановился на 23 240 байтах из 471 047. За оба запроса Slipstream
один раз не дождался продолжения записи TLS от сервера. Тест удалил адаптер
и проверил восстановление маршрутов IPv4.

**[В 18:40 на том же ПК](ROUTING_RESEARCH.md#x64-receive-counters)** без
запуска Wintun Windows приняла 29 062 байта зашифрованного потока.
Slipstream передал их все. Ещё за пять секунд новых данных не поступило,
и сработал таймер Slipstream. Клиент получил 23 589 байт самого стикера.

**[В 20:51](ROUTING_RESEARCH.md#x64-media-parallel-hint)** исправили потерю
приоритета рабочего адреса после обрыва параллельной загрузки. Одиночный
запрос по-прежнему получил 23 623 байта из 471 047. Wintun принимает
трафик приложений. Дальше оба режима Slipstream подключаются к серверу
через TCP-сокет Windows. [За 60 секунд на пяти адресах](ROUTING_RESEARCH.md#x64-media-receive)
продолжение ответа в этот сокет так и не пришло.

**[В 21:46–21:51](ROUTING_RESEARCH.md#x64-media-data-segments)** Windows
во всех восьми проверках насчитала по 25 TCP-сегментов с данными в сумме
за оба направления. При этом дошло от 5 306 до 24 959 байт файла.
Slipstream сменил адреса и режимы, но ни разу не получил весь ответ.
По счётчикам нельзя определить, где именно остановилась передача.

**[В 22:37–22:51](ROUTING_RESEARCH.md#x64-media-engine)** новый модуль
на Rust с отдельным драйвером WinDivert проверили на том же ПК без zapret.
Ни один из 12 запросов через модуль и 12 через обычный Slipstream не получил
стикер целиком. В последней паре Windows получила подтверждения обоих
опытов с изменённым порядком сегментов. В первом дошло 24 472 байта файла,
во втором клиент не смог прочитать заголовки HTTP. Передачу через этот
модуль в системный режим не включаем.

**[В 23:41](ROUTING_RESEARCH.md#x64-media-fragments)** исправленный
системный обработчик распознал оба запроса, хотя в первой записи TLS
был всего один байт. Аватар получен целиком. Стикер остановился
на 23 589 байтах из 471 047. В тесте UDP ответ, пришедший во время
открытия нового сокета, дошёл до клиента ровно один раз. Реальный
звонок пока не проверяли.

**[В 23:48–23:53](ROUTING_RESEARCH.md#x64-media-queues)** совместили
разбиение TLS и изменение порядка сегментов TCP. Весь файл не пришёл
ни в одной из двух попыток. Проверили и исправили ещё две причины
потери ответов в очереди UDP. На ПК прошли 28 проверок TCP и UDP,
включая закрытие соединения во время чтения ClientHello без имени сайта.

**15 декабря, [00:29](ROUTING_RESEARCH.md#x64-first-flight) и
[00:45](ROUTING_RESEARCH.md#x64-auto-trial).** Самостоятельный вариант
дважды получил весь стикер. Затем Slipstream сам выбрал его для проверки
через Wintun. Стикер с аватаром и два параллельных стикера загрузились
полностью. Выбор способа и ожидание свободного адреса заняли ещё около
девяти секунд.

**[В 00:53–00:55](ROUTING_RESEARCH.md#x64-auto-gallery)** выбор занял
1,018 с и ещё 0,133 с ушло на ожидание свободного адреса. Через Wintun
загрузились сразу три аватара и 12 миниатюр, затем повторно большой
стикер. Edge открыл копии файлов с теми же контрольными суммами.
[В 01:02](ROUTING_RESEARCH.md#x64-auto-interrupt) отмена при активном
маршруте вернула исходные настройки. Следующий запуск проверил все
16 ответов с первой попытки.

**[В 01:17–01:23](ROUTING_RESEARCH.md#x64-edge-frames)** Edge загрузил
16 изображений и декодировал 25 кадров, когда мы выбрали один текущий
адрес CDN в тестовом профиле. С обычным DNS все семь подключений прошли
без выбранной стратегии. Осталось проверить причину расхождения, соседний
сайт на общем адресе и сам Discord. В обычном режиме запуска новый подбор
сетевого способа пока отключён.

**[В 01:40](ROUTING_RESEARCH.md#x64-edge-set)** Slipstream подобрал
рабочий способ для каждого из пяти адресов CDN. В Edge загрузились
9 из 16 изображений. У семи подключений с ECH видимое имя отличалось
от адреса CDN. Скрытое имя по IP не угадываем. [В одном окне с обычным DNS](ROUTING_RESEARCH.md#x64-edge-pair)
зеркало загрузило 13 из 13 ресурсов, основной сервер — 0 из 16.

**[В 02:09](ROUTING_RESEARCH.md#x64-edge-preferred)** Slipstream выбрал
для каждого имени самый быстрый из проверенных адресов. В отдельном
профиле Edge открылись все 29 ресурсов, включая обе анимации по 25 кадров.
Выбранные адреса действовали только в тестовом окне. Остаются проверка
с обычным разрешением имён и сам Discord Desktop.

**[В 02:31–02:49](ROUTING_RESEARCH.md#x64-preview-handoff)** Windows
загрузила все 17 файлов с обычным DNS. В браузерном режиме Slipstream
повторно обрабатывал начало соединения, которое уже проходило через
системный адаптер. После исправления в новом профиле Edge открылись
29 из 29 изображений. У обоих стикеров проверили все 25 кадров.
На пересобранной версии результат повторился. Оба режима насчитали
одни и те же 14 локальных соединений. Адреса в браузере не задавали.
Этот результат пока относится к
совместной проверке двух режимов. Остались обычный Edge, установленный
Discord и проверка соседнего сайта на общем IP.

**[В 02:59](ROUTING_RESEARCH.md#x64-preview-rolling)** освободившийся
обработчик сразу берёт следующий адрес. В этом запуске подбор занял
5,48 секунды, в предыдущем — 7,18. В третий раз проверили 29 из 29
изображений. На всех десяти адресах выиграл Flight.

**[В 03:09](ROUTING_RESEARCH.md#x64-preview-repeat)** два чистых профиля
Edge через Browser Preview загрузили 58 из 58 изображений за один сеанс.
[В двух сетях](ROUTING_RESEARCH.md#x64-selector-networks) один и тот же
код сам выбрал Flight на домашнем ПК и обычную передачу Relay на другой
Windows. Оба раза стикер и аватар пришли целиком. Смену условий внутри
одного сеанса пока проверили только в автоматических тестах.

**[В 03:23](ROUTING_RESEARCH.md#x64-proof-order)** исправили гонку при
параллельных проверках. Теперь Slipstream учитывает результаты в том
порядке, в котором завершились загрузки. На ПК обе галереи снова прошли целиком. Затем
[проверили общий IP](ROUTING_RESEARCH.md#x64-desktop-ownership) на локальном
стенде с пятью клиентами. Обычный Edge на ПК по-прежнему получил 26 из 26
файлов с зеркала и 0 из 32 с основного CDN.

**[В 03:35–03:37](ROUTING_RESEARCH.md#x64-forward-outcomes)** на одном
и том же ПК через Browser Preview загрузились все 58 изображений.
В обычном Edge загрузились 14 из 26 с зеркала и 0 из 32 с основного CDN.
Все 14 ошибок передачи пришлись на соединения с другим внешним именем
ECH. Подставлять скрытое имя по IP нельзя. Новый подбор пока работает
только в тестовом режиме.

**[В 03:40](ROUTING_RESEARCH.md#x64-wave-relay)** на ПК через Wintun
загрузился и стикер Wave. Со сжатием и без него получили одинаковые
173 015 байт анимации. Ещё четыре загрузки стикера в формате APNG прошли
проверку SHA-256. После этого в коде отделили проверенный выбор обычной
передачи от отсутствия результата для адреса. Повторный запуск в Discord
на ПК остаётся отдельной проверкой.

### 16 декабря · Проверка после перезагрузки

[На физическом ПК без zapret](ROUTING_RESEARCH.md#x64-physical-reboot)
Windows curl получил все шесть файлов с верными хешами. Через Browser
Preview загрузились 58 из 58 изображений, в обычном Edge — 14 из 58.
[На GitHub](https://github.com/aiwaki/slipstream/actions/runs/49623218995)
два тестовых профиля с закреплёнными адресами прошли проверку 58/58.
[После правки входа](ROUTING_RESEARCH.md#x64-login-open) системный режим
дважды загрузил страницу входа и адрес шлюза. Клиент получил READY.
После отключения адаптера было видно окно обновления условий Discord.
Большой стикер в обычном режиме всё ещё обрывается на обоих серверах.
Проверка в канале остаётся открытой.

[В отдельном тестовом режиме](ROUTING_RESEARCH.md#x64-discord-application)
на этом же ПК за 26 секунд прошли 23 загрузки медиа и две проверки
серверов Discord. В одном из запусков клиент получил READY и показал
окно обновления условий. В тот раз до проверки канала дело не дошло. [Ещё два домена Discord](ROUTING_RESEARCH.md#x64-shared-origin)
делили адреса с медиасервером и шлюзом. Оба вернули обычное
перенаправление. Slipstream не засчитал их как загрузки стикеров.

[За 90 секунд на ПК](ROUTING_RESEARCH.md#x64-discord-continuity) прошли
27 загрузок. Через 40 секунд Slipstream заново проверил оба сервера
и получил ещё четыре полных стикера из этих 27. Шлюз Discord замолчал
посреди TLS-записи, через три секунды Slipstream закрыл соединение.
Поэтому проверка сеанса целиком не прошла.

[У каталога стикеров](ROUTING_RESEARCH.md#x64-discord-login-choice)
обнаружилась отдельная проблема. Из пяти адресов discord.com только
один вернул каталог целиком. С предварительной проверкой адреса
системный тест получил все 27 файлов и оба ответа каталога. В первом
успешном прогоне менять адрес не пришлось. Во втором адрес изменился
трижды, и все файлы снова загрузились. Но шлюз самого Discord завис
на 23 651 байте. Это пока внутренняя сборка для Windows x64.

[Проверки 80 и 81](ROUTING_RESEARCH.md#x64-gateway-reopen) разделили
загрузку файлов и готовность приложения. В обоих случаях пришли все
27 файлов, каталог сжатым и без сжатия. В первом запуске шлюз дважды
остановился посреди записи TLS. Во втором соединение сбросилось после
начала ответа. До READY клиент в этих двух запусках не дошёл.

[Семь запусков подряд, 77–83](ROUTING_RESEARCH.md#x64-gateway-reopen),
дали 189 полных ответов с медиа и 14 загрузок каталога. Это одни и те же
контрольные файлы. При фиксированном адресе шлюза исправили выбор
режима после обрыва. На локальном сервере Windows проверили новое
соединение после паузы и сброса. В запуске 83 сам Discord повторил
попытку уже после отключения адаптера. Установленная версия пока
работает без экспериментального механизма.

[В запуске 85](ROUTING_RESEARCH.md#x64-desktop-ready85) на том же ПК
без zapret установленный Discord дошёл до READY и оставался подключён
80 секунд до остановки теста. В отдельной проверке через Windows curl
загрузились все 27 медиафайлов и оба варианта каталога. Общая проверка
не прошла. Три соединения с discord.com оборвались после начала ответа,
три других на общих IP — до ответа. Ещё в одном случае возникла ошибка
отправки. Нужно разделить эти события и проверить отображение картинок
и анимации в самом Discord. В обычную сборку этот режим пока не входит.

[В запуске 86b](ROUTING_RESEARCH.md#x64-desktop-86) снова прошли все
27 загрузок и обе проверки каталога. Ошибок на discord.com не было.
На этот раз оборвалось соединение со шлюзом. До READY клиент не дошёл.
На тестовом сервере Windows воспроизвели такой же сброс после 21 683
байт и проверили восстановление при новом подключении. На самом шлюзе
повторного подключения в пределах теста не было.

[Сводка по запускам 77–86b](ROUTING_RESEARCH.md#x64-desktop-matrix)
показывает, почему контрольных загрузок недостаточно. В десяти тестах
с разными сборками получили 270 полных ответов с медиа. Сам Discord
12 раз сообщил о подключении и лишь один раз дошёл до READY. В тот раз
тоже были ошибки других соединений.

[В запуске 87](ROUTING_RESEARCH.md#x64-gateway-concurrent) Discord сам
повторил подключение через минуту. Slipstream сменил режим на второй
попытке. Оба раза ответ шлюза остановился внутри записи TLS. Все 27
контрольных загрузок прошли, но клиент так и не получил READY.

[В запуске 89](ROUTING_RESEARCH.md#x64-gateway-controls) Discord
продержался в READY 77 секунд, до остановки теста. В запуске 90 шлюз
перестал отвечать, хотя Slipstream успел передать целые записи TLS.
Windows сообщила о 139 неподтверждённых байтах и сбросе соединения.

Исправили [потерю соединения после отправки](ROUTING_RESEARCH.md#x64-media-handoff).
Если во время очистки истекали 36 секунд с проверки маршрута,
Slipstream мог прервать уже начатую загрузку. Тест воспроизвёл этот
случай на границе таймера. Отдельно остаётся проверить, как отображаются
картинки и стикеры в самом Discord.

[Две проверки на одной сборке](ROUTING_RESEARCH.md#x64-cold-session-edge)
показали, что выбор адреса по-прежнему важен. Когда тестовый Edge получил
проверенный адрес для каждого имени, он отрисовал 58 изображений из 58
в двух чистых профилях. При обычном выборе адресов загрузились только
13 из 29 в первом профиле. В обоих случаях шлюз Discord сбросил соединение.

[В запуске 94](ROUTING_RESEARCH.md#x64-session-reset) Discord дошёл
до READY и оставался подключённым 86 секунд, до конца проверки.
В двух чистых профилях Edge с явно заданными адресами открылись
58 из 58 изображений. Шесть соединений оборвались. Исправили ошибку,
из-за которой сброс одного соединения мог прервать остальные загрузки.

[В запуске 96](ROUTING_RESEARCH.md#x64-login-isolation) без браузера
прошли все 27 загрузок медиа и четыре контрольных запроса. После
разделения истории соединений с ECH и без него сбросов при чтении
не было. Сам Discord сообщил о подключении, но до READY не дошёл.
Оба раза Windows дольше пяти секунд показывала отключённый адаптер.

В [проверке 99](ROUTING_RESEARCH.md#x64-edge-image-state) Discord
дошёл до READY. В обычном Edge с зеркала загрузились 13 из 13 файлов.
На CDN три аватара и 12 миниатюр ещё ожидали ответа на момент снимка.
Запрос анимации завершился по тайм-ауту. В той же проверке через
системный клиент Windows полностью пришли все 23 файла первого этапа.
Сама по себе успешная загрузка через него ещё не доказывает, что
Discord покажет картинки и анимацию в чате.

[На одной системной сборке](ROUTING_RESEARCH.md#x64-media-visible-names)
через встроенный прокси Slipstream загрузились 58 из 58 изображений,
включая четыре анимации. В обычном Edge через системный режим
прошли только 26 с зеркала. На 14 соединениях внешнее имя TLS
не совпало с ожидаемым, и ответ не пришёл. Угадывать сайт по общему
IP нельзя. [Позже в самом Discord](ROUTING_RESEARCH.md#x64-desktop-189)
картинки и стикеры открылись через отдельную команду запуска.

### Исходный план проверки изображений на физическом x64

Результаты по изображениям приведены выше. Для звонков действует
[отдельный план](#windows-voice-plan).

На этом ПК проверяем самостоятельную работу Slipstream без zapret.
Лабораторный вариант C с программой winws исключён из плана.
[Предыдущая серия A–B–B–A](ROUTING_RESEARCH.md#x64-no-reference) уже
воспроизвела сбой. Повторять её при неизменном коде и сети незачем.

| Этап | Что проверяем | Критерий перехода |
|---|---|---|
| 1. Внешнее соединение | Сравнить текущий Slipstream (B) с самостоятельным вариантом (D) на одном адресе из свежего ответа DNS. Один клиент, новое соединение на каждую попытку. Во второй серии поменять порядок. | В обеих сериях D одним запросом получает HTTP 200, 471 047 байт и [совпадающую контрольную сумму SHA-256](ROUTING_RESEARCH.md#x64-sticker-reuse). Если B тоже проходит, преимущество D ещё нужно подтвердить. |
| 2. Системный режим | Проверить тот же файл через Wintun, две параллельные загрузки, повторное обращение и посторонний сайт на общем IP. | После остановки и отмены восстанавливаются исходные маршруты. Другие соединения продолжают работать. |
| 3. Изображения | В чистом профиле Edge проверить три аватара и 12 миниатюр. В установленном Discord проверить новые картинки и движение стикера при первом и повторном открытии канала. | Загружаются 3/3 и 12/12. В Discord картинки и анимация видны без перезагрузки. |
| 4. Голос и видео | Проверить звук в обе стороны, паузу в разговоре и просмотр стрима не менее минуты. | После тишины собеседники слышны, видео продолжает двигаться. Записать отдельный итог для голоса и видео. |

Скачивание по частям не засчитываем за загрузку в Discord. Сохраняем
сквозное TLS-соединение без повтора клиентских запросов. Не меняем
внешние службы, DNS и UDP. Не направляем Discord через Geph или Mac.

<a id="development-status"></a>
## Статус разработки / Development status — 2026-11-01

### Русский

[Slipstream 0.1.9-preview.33 опубликован](https://github.com/aiwaki/slipstream/releases/tag/v0.1.9-preview.33).
В выпуск вошли исправления отмены запросов, обработки неполных DNS-ответов,
учёта недоступности Geph и остановки обработчиков, а также Telegram transport
1.11.2. Geph 0.4.3-r4 сохраняет ранее выпущенные замену RSA и правку кеша
авторизации Free/Plus. Стабильный релиз не изменился.

На отдельных Mac в CI проверены выход, остановка и восстановление Geph, четыре
сайта в Safari и Chrome, установка пакета, откат и 1800,12 секунды работы в фоне.
Обычный публичный переход `.32 → .33` через меню с отменой и повторной установкой
подтверждён. Отдельный публичный сценарий подтвердил восстановление `.32`,
если `.33` завершить до подтверждения запуска. Установка на пользовательском
Mac, длительные звонки, видео и сон/пробуждение не подтверждены.
Источники и границы проверок — в [RELEASES.md](RELEASES.md#published-preview-33--2026-11-01).

| Продолжающаяся работа | Что осталось |
|---|---|
| Восстановление соединений | Проверить длительные пользовательские сеансы. Отдельные исправления выпущены в `.33`; старый PR #376 не включён целиком, его неподтверждённые расширения не считаются обязательными исправлениями. |
| Telegram ([PR #445](https://github.com/aiwaki/slipstream/pull/445)) | Транспорт 1.11.2 опубликован в `.33`; живой сеанс Telegram требует отдельной проверки. PR #386 закрыт как заменённый. |
| Сборка Geph ([PR #384](https://github.com/aiwaki/slipstream/pull/384)) | PR остаётся открытым. Исправления сессий и SQLite-кеша вошли ранее через PR #388; замена RSA и правка Free/Plus-кеша выпущены отдельно в `.32`. PR целиком не включён; исследовательская native SQLite не активирована. |

### English

[Slipstream 0.1.9-preview.33 is published](https://github.com/aiwaki/slipstream/releases/tag/v0.1.9-preview.33).
It includes request-cancellation, incomplete DNS response, Geph admission
accounting and worker-shutdown repairs, plus Telegram transport 1.11.2.
Geph 0.4.3-r4 retains the previously released RSA replacement and Free/Plus
auth-cache repair. The stable release is unchanged.

Disposable Macs in CI covered Quit, Geph stop/recovery, four sites in Safari
and Chrome, package update, rollback and 1800.12 seconds of background operation.
The ordinary public `.32 → .33` menu path passed cancellation and installation.
A separate public run verified restoration of `.32` after terminating `.33`
before its startup acknowledgement. Installation on the user's Mac, sustained
calls, video and sleep/wake remain unverified.
See [RELEASES.md](RELEASES.md#published-preview-33--2026-11-01) for evidence and its limits.

| Ongoing work | What remains |
|---|---|
| Connection recovery | Validate sustained user sessions. Scoped repairs shipped in `.33`; the old PR #376 is not imported wholesale and its unproved extensions are not required fixes. |
| Telegram ([PR #445](https://github.com/aiwaki/slipstream/pull/445)) | Transport 1.11.2 shipped in `.33`; a live Telegram session still needs validation. PR #386 is closed as superseded. |
| Geph build ([PR #384](https://github.com/aiwaki/slipstream/pull/384)) | The PR remains open. Session and SQLite-cache fixes shipped earlier through PR #388; the RSA replacement and Free/Plus auth-cache repair shipped separately in `.32`. The whole PR is not included; native SQLite research is not activated. |

For exact commits, checks, and remaining gates, see [CURRENT_STATE.md](CURRENT_STATE.md).
The milestone descriptions below are the longer-term plan, not a claim that the
current download includes every candidate change.

## Baseline

The July 2026 audit found the existing routing layer ahead of the previous
roadmap: routing health, canaries, signed policy bundles, rollback, auto
geo-exit, and exact-host recovery already exist. The baseline passed 152 Python
tests and 30 Rust tests.

The main risks were below routing policy: global PF ownership, broad process
recovery, Geph secret permissions and listener identity, unversioned status,
large lifecycle modules, and a non-reproducible release pipeline.

## M0 - Safe Base

Target: before the next workstation-safe preview release.

- Keep Slipstream rules in the private `com.apple/slipstream` anchor.
- Never load Slipstream rules into the global PF ruleset, edit `/etc/pf.conf`,
  or call `pfctl -d`.
- Pair `pfctl -E` with its owned token and `pfctl -X`.
- Treat macOS `lo0 (skip)` as external kernel state. Clear only that interface
  bit under a durable owner-only lease after private rules are loaded; restore
  and prove it before releasing the PF token. Never reload the global ruleset
  merely to make the loopback interface visible to PF.
- Manage daemon and Geph by launchd label plus verified PID/executable identity;
  never use broad process-pattern kills.
- Treat daemon install and upgrade as a transaction: a fresh owned status,
  exact listener, and matching private-PF state are required before success.
  Failure disables the label and removes only owned plist/runtime/PF state.
- Treat an absent or disabled daemon label as durable stop intent. Startup and
  watchdog recovery do nothing until the user explicitly requests restart.
- Make daemon shutdown a one-way transition: stop status publication before
  cleanup and serialize final status removal with every in-flight writer.
- Require ownership proof for bundled Geph on `:9954`; treat external `:9909` as
  read-only diagnostics unless explicitly selected.
- Keep Geph config owner-only and secret-bearing files at `0600`.
- Detect active transparent HTTPS interceptors that precede `com.apple/*`;
  pause without touching their anchors and re-arm when the conflict clears.
- Keep `LICENSE` canonical, list bundled licenses separately, and remove unused
  README assets.
- Make scheduled vendor updates open PRs; require a passing `checks` job before
  merging to `main`.

Gate: install, restart, update, failed install, and uninstall leave an external
PF sentinel and `zapret` anchor unchanged; no detached owned listener remains;
unknown processes are never signalled; secrets are not readable outside the
owning user.

CI covers both script-mode and packaged-app cold install, same-artifact
reinstall, restart, and uninstall with a sibling anchor and a long-lived
sentinel PF state. Cross-version rollback starts only after a safety-qualified
release exists; stable distribution remains a separate M3 gate.

The primary-Mac delivery failures exposed kernel `lo0 (skip)` state, an
unbounded startup resolver call, and a temporary coordinator that tried to hash
the deliberately unreadable installed daemon. The first two boundaries are
closed by disposable lifecycle gates. Installed-artifact attestation now
belongs to the same privileged transaction that copies and starts the daemon:
it verifies the exact regular-file identity, SHA-256, owner, mode, launchd PID,
exclusive listener, StatusV2 state, and private-PF state, then atomically emits
only bounded evidence for the tray. The record lives in persistent system
Application Support rather than reboot-volatile `/var/run`; a root-only
hard-link witness detects removal or replacement of the installed path without
letting the tray read daemon bytes. Frozen installs remain root-only mode
`0700`; the console-user baseline uses fixed macOS resolver and HTTPS tools
instead of executing the installed PyInstaller daemon. The packaged disposable
gate must prove both successful commit and injected post-verification rollback
to a daemon-free baseline. Exact-main CI/audit and the protected account-backed
Geph/Chromium gate now pass for artifact `9137909918`; it is the sole candidate
for one later short user-present workstation smoke with immediate rollback on
the first failure.

## M1 - Autonomous Routing V1

- Normalize runtime evidence as `ConnectionOutcome`: service group, route
  class, backend, failure phase, bytes, duration, and reason.
- Select rate-limited safe actions through a pure `RecoveryAction` reducer.
- Keep Discord and YouTube on local bypass with exact-host re-sweep. They never
  fall through to Geph.
- Never fall an intercepted geo-exit connection through local desync. If the
  app-owned backend is unavailable, preserve the exact pre-PF destination
  through a bounded plain probe while local bypass stays active. A full-tunnel
  user VPN owns the default route and makes Slipstream dormant; split/per-app
  equivalence requires separate qualification. Restarting a live Geph process
  must be daemon-coordinated after routing is idle.
- Let unknown hosts try only the local adaptive ladder. A successful Geph
  payload proves tunnel health, not that a host requires a foreign exit;
  geo-exit remains explicit reviewed policy.
- Move Geph to a user LaunchAgent with `KeepAlive`; the tray becomes a settings
  client rather than a lifecycle dependency.
- Keep external DNS, VPN, PAC, and proxy state read-only.

Progress: runtime local-bypass misses, geo-exit failures, and repeated unknown
host stalls now enter one normalized reducer. Local PF readiness is independent
from optional Geph readiness; backend failure cools only Geph and cannot disable
Discord/YouTube routing. Owned Geph runs in a user LaunchAgent with `KeepAlive`;
after repeated post-wake failures, the daemon can cool the backend, wait for
active tunnel sessions to drain, verify the exact user job and listener
identity, and kickstart that job without the tray. Disposable CI runs two
installed-daemon suspend/resume and network-change
re-arm cycles for both the source installer and the frozen daemon from the
packaged app. It also launches the exact packaged tray as the original user,
crashes and restarts only that verified process, and opens fresh non-root HTTPS
clients, clean-profile Google Chrome processes, and fresh UID/path-verified
Safari processes with isolated WebDriver sessions before and after the crash.
The same daemon PID and private anchor must survive while an unrelated PF
anchor, state entry, and live connection remain unchanged. A protected,
main-only account-backed gate now exercises the packaged tray, exact owned
Geph listener, a real Steam HTTPS payload, tray-independent operation, and
LaunchAgent `KeepAlive` PID replacement while preserving an unrelated `:9909`
listener. Semantic signals v1, v2, and v3 now require browser-owned evidence,
independent exact-host confirmation, and one bounded reload without replaying
the failed transparent request. Live main
`fcbcedaa4e812e5080a00ce3d7f4bb8e89c6aff5` passed exact-main CI, audit,
Windows, and protected owned-Geph qualification. Protected run `31587594114`
and artifact `9137909918` passed the extensionless automatic
`original -> worker -> original` path, all three extension semantic scenarios,
styled resources, owned-Geph lifecycle, packaging, signing, and cleanup.

Controlled workstation transaction
`271C43D9-4906-4AF3-88E8-C2EF146A33ED` then exposed the remaining Chromium
distribution boundary: the exact native-host manifest was registered, but a
fresh isolated branded-Chrome profile did not contain the unpublished
extension, so the first semantic smoke stayed pending and emitted no daemon
event. Exact rollback restored application hashes and every network/runtime
invariant. PRs #324-#335 superseded that distribution dependency with a local,
lazy, packaged browser worker that requires no extension, Developer Mode,
publisher account, or browser setup and automatically completes the original
navigation. The deterministic Web Store package and disclosures remain valid
archival deliverables, but publisher upload and clean-profile extension
enablement are no longer M1 prerequisites. Any later controlled workstation
transaction must use only exact protected artifact `9137909918`, preserve every
external owner, and roll back on its first failed required smoke. A physical
default-route/lid-close transition on a disposable Mac remains a separate M1
gate.

Gate: routing and Geph recover after tray crash, browser restart, network
change, and sleep/wake without manual buttons.

Every routing change also passes the deterministic data-plane traffic-contract
matrix: local bypass, geo exit, direct Telegram, generic local traffic, and
geo-backend isolation with system-route fallback. The matrix exercises the
production handler with fake endpoints; it complements, rather than replaces,
live canaries and PF lifecycle qualification.

## M2 - Contracts And Code

- Introduce privacy-bounded `StatusV2` sections for daemon, routes, backends,
  environment, and recovery state. Done in the transition release.
- Keep hostname-level and detailed network events out of world-readable status.
  Done for StatusV2 and root-owned raw logs at `0600`. Diagnostic exports stay
  sanitized and user-owned.
- Let the tray read V1 and V2 for one transition release. Done.
- Split the Python daemon into policy, reducer, probes, Geph backend, macOS PF
  adapter, and lifecycle modules. The pure policy classifier, recovery
  model/reducer, low-level macOS PF adapter, and owned-Geph identity adapter are
  now isolated; PF/Geph runtime orchestration and the remaining adapters are
  pending.
- Split the Rust tray into status client, diagnostics, installer, Geph config,
  and menu orchestration. Status freshness and the V1/V2 compatibility
  projection now live in an isolated status client. Diagnostic redaction, log
  tailing, recovery-state parsing, and owner-only export primitives are also
  isolated. Geph user settings, Keychain ownership, and legacy-secret migration
  now live behind a separate configuration adapter; runtime/LaunchAgent control,
  summary construction, installer facts, and UI orchestration remain.
- Keep Python transport; avoid a big-bang rewrite.
- Add language-neutral policy fixtures and recovery vectors. Done for contract
  v1. Deterministic address-attempt planning and route-scoped circuit breaking
  now have isolated v1 contracts executed by both Python and Rust. A pure
  connection-race state machine now
  circuit-gates before resolution and drives the address planner through
  language-neutral commands/events. Scripted resolver and connector adapters
  cover stalls, resets, family fallback, deadlines, circuit isolation, and
  late completion without network I/O. The Python socket adapter executes those
  commands against numeric candidates, transfers only the winning stream, and
  closes every loser or cancelled task. A policy-preserving runtime wrapper now
  races the existing first-payload probes inside already-selected local, Xbox
  DNS, and proven Smart DNS backends. It does not race routes or backend classes.
  A separate v1 runtime-registry contract now persists only complete backend
  outcomes across requests: one full protected local ladder is one local-engine
  result, while proven Smart DNS and verified owned Geph have independent
  geo-exit keys. The registry is bounded by idle TTL and deterministic LRU;
  eviction only forgets suppression and cannot select a different route.
  Unknown and direct traffic never enter persistent circuit state, and protected
  local groups still have no Geph edge. Fake handler endpoints cover
  stalled-first/healthy-second address races, per-ladder failure accounting,
  backend isolation, and unknown-host non-promotion. IPv6 use in the current
  daemon dialers and other platform adapters remain pending and require separate
  evidence.

## M3 - Release-Grade macOS

- Keep the Rust tray warning-free with strict Clippy in the required macOS
  checks job. Done.
- Pin every external GitHub Action to a reviewed immutable commit, build
  JavaScript with Node 24 LTS, and make macOS dependency installation explicit
  and fail-closed. Done.
- Keep stable app, preview app, and internal Geph releases visibly distinct;
  only stable app releases may update GitHub's latest pointer. Done.
- Pin Python/PyInstaller dependencies with hashes. Done for separate runtime,
  test, and build graphs on Python 3.13.14; CI, release, and legacy source
  installs require hashes and binary wheels.
- Fetch exactly the Geph version recorded in `vendor/geph/VERSION`; verify
  the matching asset version, checksum, and arm64 architecture. Done for the
  release workflow. App payloads now receive GitHub OIDC/Sigstore SLSA
  provenance and SPDX attestations after internal verification.
- Set an explicit Tauri target and publish an artifact manifest plus SBOM. Done
  for `aarch64-apple-darwin`: app releases carry a deterministic, target-resolved
  SPDX 2.3 inventory and a source-bound SHA-256 manifest for the complete
  payload set.
- Audit the exact application SBOM on pull requests, `main`, a weekly schedule,
  and before every release. Done with a checksum-pinned OSV Scanner and an
  expiring, fail-closed review policy; the published report is bound into the
  artifact manifest. The separately built Geph binary now has an exact
  crates.io digest, reviewed `Cargo.lock`, two-target SPDX inventory, full
  transitive audit, and verified provenance/SBOM attestations. New Geph versions
  pass through a source-contract PR before any binary is published.
- Run full tests and a privileged PF-anchor sentinel test in release CI. The
  release workflow now runs the sentinel against the exact signed `.app` before
  publishing; broader release test coverage remains pending.
- Separate preview and stable channels. Manual builds now create non-updating
  GitHub prereleases. Stable tag events fail before checkout until Developer ID,
  hardened runtime, notarization, and stapling are implemented as a fail-closed
  publication gate.
- Define production custody and rotation for policy-signing keys. Remote policy
  stays off by default; preview releases omit its channel until stable custody
  and rollback are reviewed.

Gate: clean install, update, rollback, and uninstall need no manual PF, proxy,
or file cleanup.

## M4 - Cross-Platform Core

- Extract a pure Rust `slipstream-core` for policy parsing, classification,
  recovery reduction, signed updates, and StatusV2 types.
- Keep sockets and OS calls in adapters; run Python and Rust against identical
  golden vectors.
- Adapter order: Windows, Android, Linux, then an iOS feasibility gate.
- Treat Tauri as the shared shell only. Networking remains native per platform.
- External VPN coexistence remains explicit and non-mutating, especially where
  Android permits only one active VPN service.

### Deferred: bypass-aware tethering

- Add a platform feasibility gate for sharing an app-owned Geph route with
  devices connected to the user's Wi-Fi/USB hotspot. Do not assume that device
  VPN routes also cover forwarded hotspot traffic.
- Android must prove the downstream packets actually enter the owned adapter on
  each supported OS/device class. `VpnService` covers one user/profile, public
  tethering control starts at API 36 and may lack change permission, and vendor
  tethering offload can bypass the app processor. Without a proved native path,
  offer only an explicit app-owned HTTP/SOCKS relay that the client device opts
  into; never require root or mutate another VPN.
- iOS remains a feasibility gate. Public NetworkExtension APIs configure device
  VPN routes and Wi-Fi join credentials, but expose no ordinary-app contract for
  creating Personal Hotspot or forcing its downstream clients through a packet
  tunnel. Do not advertise transparent hotspot coverage unless a signed,
  supported public-API prototype proves it on disposable devices.
- Desktop adapters may later expose the same explicit relay on a selected local
  interface, with authentication, a client cap, no default LAN binding, and no
  mutation of Internet Sharing, external DNS/proxy/PAC/VPN, or firewall owners.

Gate: a second physical device must receive a complete payload through the
declared owned backend, direct/local-only services must retain their policy,
disconnect and uninstall must remove only Slipstream-owned listeners/state, and
unsupported platforms must fail closed with no network change.

Progress: `crates/slipstream-core` now owns the deterministic address-attempt,
route-circuit, bounded registry, connection-race, routing-policy, and recovery
modules. Python and Rust run the same frozen policy and recovery v1 vectors,
including the protected Discord/YouTube no-Geph invariant. The core also owns a
privacy-bounded, forward-compatible StatusV2 model; a language-neutral fixture
freezes its exact legacy tray projection while V1 remains accepted. A separate
manifest contract now gives Python and Rust the same normalization, bounded
hostname validation, structured failures, first-match protection, and
static/geo table separation. Signed-bundle contract v1 now also freezes
Python-compatible canonical bytes, SHA-256 identity, Ed25519 verification, and
structured envelope failures in both languages. Activation contract v1 now
freezes compare-and-swap trial, health, rejection restore, stale-event, and
single-slot rollback transitions as ordered data-only actions. Health evidence
is bound to both policy content and a monotonic trial generation, preventing a
late result from an aborted attempt from committing a retry of the same SHA-256.
The existing Python daemon now runs verified apply, health, persistence,
rejection restore, startup load, and rollback through that reducer. Its owned
policy files use compensating transactions, legacy persisted state remains
readable, and every consumed trial generation is made durable before candidate
activation. Persisted signed provenance survives content equality with the
bundled manifest, while a new envelope for the already-active canonical hash
remains a v1 no-op. The remote channel remains disabled and no production trust
key is present. `crates/slipstream-windows-adapter` is now the first platform
boundary. Its isolated v1 harness consumes all frozen policy, recovery,
StatusV2, bundle, and activation contracts through an injected effects trait.
The recording implementation proves effect ordering and compensation without
native APIs, processes, files, services, DNS, proxy, VPN, sockets, or packets.
An isolated service-lifecycle v1 contract now adds exact content-addressed
ownership, transactional install compensation, intent-first start/stop and
uninstall, bounded crash recovery, final-state proofs, and fail-closed handling
when compensation cannot be verified. Its recording executor never calls a
native service manager or touches the host. A target-scoped read-only SCM
observer now queries only the exact Slipstream service name, maps native status
conservatively, preserves the configured binary command, and treats only the
service-not-found result as absence. It does not infer ownership or expose a
mutating API. A separate pure ownership contract now requires an owner-only
record, canonical SCM command, exact executable path and SHA-256, positive
generation, and stable SCM state before producing an owned identity. Missing or
inaccessible evidence remains unknown and mismatches are foreign. A Windows-only
read-only collector now resolves the machine record through the system
`ProgramData` known folder, proves the opened file's final path, non-reparse
regular-file identity, owner and restrictive DACL, parses bounded strict-v1
JSON, and hashes the exact opened executable handle. Its disposable Windows
smoke combines those native proofs with the frozen reducer. A separate native
payload effect now stages only a source whose opened-handle SHA-256 matches the
content-addressed identity. It creates owner-only pending files, flushes and
renames the executable before the owner record commit marker, reopens both
through the collector, and compensates only transaction-owned handles. A
separate lifecycle-state transaction persists strict bounded intent and
active-install records under the same protected machine directory. Pending
files are durable interruption evidence; inaccessible, invalid, permissive, or
identity-inconsistent records block mutation. Active install commit requires
the exact running intent and already-proven staged payload, while removal
requires an absent tombstone and preserves it. Stable state is only input to a
later action-specific ownership gate, not SCM authorization. Neither filesystem
effect has an SCM, process, DNS, proxy, VPN, socket, or packet API. A shared,
bounded, machine-wide operation lock now serializes durable-state, staged-payload,
and SCM effects so authorization evidence cannot change during a native mutation.
The returned kernel object is accepted only after its owner and DACL independently
prove that no untrusted principal can wait, acquire, or rewrite it.
A separate pure v1 SCM gate
now binds each register, start, stop, or unregister action to compatible durable
intent, exact staged payload, and exact read evidence. Its native effect opens
only `dev.slipstream.service`, requests one mutation right plus query rights,
and rechecks the same service handle before acting. An accepted stop keeps that
handle and waits to an exact bounded `Stopped` observation before cleanup may
continue; it never enumerates or
reconfigures services and has no process or networking surface. Disposable CI
qualifies exact registration and removal. A single native compositor now holds
the shared operation lock across each complete action, verifies readiness and
terminal states against the same content-addressed identity, waits for actual
SCM absence after deletion before payload removal, and defers active-record
clearing when post-commit compensation still has owned SCM or payload state.
The disposable full-lifecycle gate builds a minimal real Windows service and
exercises install, stop, start, bounded crash recovery, uninstall, and an
injected failure after durable install commit. PR #152 qualifies that gate in
Windows CI. PR #153 adds the production-facing controller: it acquires the
shared lock before reading durable intent or live SCM/ownership evidence,
reconstructs actionable state only from an exact committed owned identity, and
holds the lock through the complete reducer command and native compositor.
Repeated identical install and terminal uninstall are idempotent; foreign,
unknown, interrupted, and inconsistent evidence remains non-mutating. A second
disposable gate proves that a failed crash restart persists its bounded attempt
and a later controller process resumes recovery before uninstalling exactly.
PR #154 adds the production no-network service host and management binary. Exact
`--service` is the only SCM mode; explicit management commands hash the current
executable and consume the qualified controller. The host reports bounded
start, running, stop-pending, and stopped states, accepts stop and shutdown, and
emits versioned management results. Separate-process Windows CI proves
idempotent install, stop, start, and uninstall against the real SCM, including
PID replacement after restart. Windows data-plane contract v1 now freezes the
request/session and worker lifecycle as pure commands and events. Deterministic
fake effects cover readiness, first-payload stalls, reset before payload,
partial-payload stream failure, caller cancellation, shutdown cancellation,
bounded forced close, resource ownership, and late completion. Route, strategy,
service group, and backend must agree with a fresh classification through the
active validated policy tables before a session starts; Discord and YouTube
cannot hide behind caller-supplied `generic` metadata and have no Geph edge.
External DNS, proxy, PAC, and VPN state remains untouched. Effect commands are
failure-atomic, and a partially completed batch resumes from an exact cursor
without replaying an opened or closed resource. Monotonic session IDs and
bounded terminal retention also prevent a stale completion from targeting a
reused request ID without allowing service state to grow forever. The pure
worker-host composition now orders those data-plane effects with SCM: readiness
gates `RUNNING`, startup failure is terminal, `STOP_PENDING` precedes bounded
cancellation, and `STOPPED` follows only worker termination. The production
host consumes the same contract through an injected no-network effect.
Deterministic vectors cover normal stop, forced deadline, late completion, and
interrupted mixed effect batches. The first native socket primitive is direct
connector v1: it accepts only an opaque, active-policy-validated direct plan
with a canonical numeric endpoint, bounds every buffer,
queue, connect, and first-payload interval, and maps connect, payload, reset,
close, cancellation, deadline, and shutdown back into the frozen data-plane
events. A native effect stages the plan before `StartSession`, owns the socket
until `CloseSession`, retains bounded terminal evidence, and rejects every
non-direct backend. Loopback CI exercises the real reducer/effect chain plus a
reset after partial payload. The production SCM host deliberately remains
no-network until a separate ingress can provide trusted numeric endpoint
evidence and an adapter-owned client stream; no resolver or multi-backend
transport was added.
Windows direct ingress v1 now binds that numeric endpoint to fresh
`original_destination` evidence, the reducer-issued request/session identity,
and one non-cloneable accepted client stream. Preloaded bytes are rejected and
backend payload is reported only after client delivery. The relay bounds client
and backend reads, channels, connector buffering, retained state, and both
backpressure intervals. Client-first close cancels without fabricating a
backend failure; upstream stall is an explicit reset. A native loopback gate
drives multi-megabyte traffic in both directions plus reset, cancellation,
deadline, and shutdown paths. Deterministic relay-state tests qualify the exact
first-delivery and no-progress boundaries without depending on platform TCP
buffer sizing or autotuning. This still does not activate production traffic:
the SCM host stays no-network until an independently reviewed Windows
interception source can provide the owned stream and original-destination
evidence without adding DNS or route selection to the relay.

Windows capture source v1 now freezes the lifecycle immediately above that
ingress without choosing an interception technology. A native adapter may
stage one accepted stream under an opaque one-shot resource ID and expose only
fresh canonical numeric original-destination evidence to an external admission
authority. The source allocates monotonic connection IDs, retains every stream
until an independently admitted direct request is handed off, and closes
invalid, rejected, expired, startup-racing, or shutdown-racing resources. A
failed handoff is failure-atomic and keeps source ownership for retry or
explicit compensation. Admission stop precedes bounded drain, effect batches
resume from exact cursors, terminal retention is bounded, and late events
cannot resurrect the source. The pure recording harness has no resolver,
backend selection, native interception API, or system-network mutation. The
production SCM host still does not compose it and remains no-network.

The original WFP connect-redirect design is now a frozen research branch, not
the shipping plan. Its wire, runtime, and management-session v1 contracts
remain useful compatibility records, but a production implementation would
require Slipstream to own and submit a kernel driver. Microsoft requires the
Hardware Dev Center and an EV certificate for that path; test-signing is not a
user-safe substitute. No native callout will be implemented or packaged.

The active packet-adapter direction uses the official unmodified, prebuilt and
signed Wintun 0.14.1 package. `vendor/wintun/SOURCE.json` pins its official
archive plus AMD64/ARM64 DLL identity, and
`contracts/windows-packet-adapter-v1.json` with `packet_adapter::v1` freezes
strict artifact admission. The same pure boundary reclassifies each protected
host through the active policy and can prepare only fresh public exact `/32` or
`/128` candidate plans for `local_bypass` or `geo_exit`. One resolver evidence
object must bind the same canonical host to an address set containing the
selected destination. The capability is opaque and non-deserializable, and
reserved IPv6 space is rejected.
A separate pure v1 gate requires complete, fresh, generation-bound evidence
for every hostname claimed to be bound to the same destination and admits only
one shared route class and strategy. A partial cache is never safety evidence.
A feasibility review established that read-only system DNS cannot produce the
claimed complete boundary: suffix policy is unbounded, applications may use
encrypted DNS, and Wintun has no trusted hostname context. The v1 route plan is
therefore frozen as non-authorizing research; no native issuer will be built
from that premise.
The module loads no DLL, creates no adapter, installs no route, and does not
touch the production service or external DNS/proxy/PAC/VPN state.

Wintun changes the data-plane shape: it exposes L3 packets rather than the
accepted TCP streams expected by direct-ingress v1. Remaining implementation
therefore stays phased and closed to production traffic:

1. Completed: collect archive/DLL SHA-256, PE machine, Authenticode publisher,
   signer, and timestamp evidence read-only, then qualify both exact pinned DLLs
   and tamper rejection on disposable AMD64 and ARM64 Windows without loading
   them.
2. Completed as a pure contract: `windows-packet-capture-v2` reclassifies every
   observed flow from transport-matched TLS SNI or QUIC Initial evidence bounded
   to five seconds. An exact route may widen capture but cannot authorize a
   backend. Direct, unknown, missing, encrypted, ambiguous, malformed, stale,
   unsafe, or mismatched evidence stays direct. The production host does not
   compose v2 and no native API is present.
   Capture v3 extends that frozen classifier only to require and retain the
   original nonzero destination port; zero port evidence stays direct,
   and v3 remains pure and uncomposed.
3. Completed on the exact merged commit: the smallest native lifecycle on AMD64
   and ARM64 Windows loads only the exact admitted DLL, creates one uniquely
   named adapter, starts and ends the minimum-size session, removes that
   adapter, and leaves addresses, routes, DNS, proxy, PAC, VPN, and the driver
   itself untouched. This is a compatibility subgate, not capture or routing
   authorization.
4. Completed on the exact merged commit: terminating the exact child process
   while its unique adapter and session remain live removes that adapter
   without Rust cleanup on native AMD64 and ARM64. A separate pure
   `windows-packet-egress-v1` contract now admits only short-lived pre-capture
   route evidence paired with an exact owned capture-route activation from the
   baseline epoch to the current epoch. The transition is bound to the capture
   generation, exact host prefix, stable LUID/index identities, destination,
   and an unchanged currently selected source address with the expected family
   and containing baseline prefix; every later route change invalidates it;
   it always rejects the capture interface and preserves any system-selected
   non-capture interface without classifying an external VPN. This is not
   native loop-avoidance evidence. A separate native observer now reads the
   current `GetBestRoute2` result, canonicalizes its selected source and prefix,
   and revalidates the exact LUID/index pair without a route, socket, adapter,
   DNS, proxy, PAC, or VPN effect. It does not mint route epochs or activation
   evidence. The next isolated contract consumes that opaque baseline, allows
   one pending transition, and issues an opaque current activation only after a
   second observation selects the exact host route through the owned capture
   identity. A separate feature-gated disposable owner now creates one exact
   `/32` or `/128`, retains the exact `MIB_IPFORWARD_ROW2` key, invokes the
   crate-private attestation after a fresh `GetBestRoute2` observation, removes
   only that row, invalidates the activation, and requires the original route
   and source to return. It is absent from production composition and cannot
   create an address or default route. Native qualification separately owns one
   exact `192.0.2.1/32` address on its unique disposable Wintun adapter because
   a bare adapter cannot produce a post-route source observation; that fixture
   waits for the exact `/32` to become DAD-preferred and usable as a source,
   then explicitly deletes and proves absence of both its route and address.
   PR #192 passed that gate on native AMD64 and ARM64. PR #193's exact main
   qualified no-payload IPv4 socket selection: set `IP_UNICAST_IF` in network
   byte order, read back the exact host-order interface index, bind the retained
   baseline source, connect without sending, and then prove the owned route,
   address, and adapter absent. PR #194's exact main qualified equivalent IPv6
   selection using host-order `IPV6_UNICAST_IF`, two exact `/128` source
   addresses, one explicitly owned test-only baseline `/64`, and the owned
   competing destination `/128` on native AMD64 and ARM64. PR #195's exact main
   passed one closed IPv4 UDP round trip through the Wintun receive and send
   rings with one shared deadline and no external endpoint or backend. The
   PR #196's exact main passed the same closed proof for IPv6 with its mandatory
   UDP checksum on native AMD64 and ARM64. PR #197 added a fresh constrained
   `GetBestRoute2` observation for the retained baseline
   source and LUID while the exact capture route is active; caller-repeated
   baseline fields cannot authorize the disposable active probe. Its exact main
   passed that gate on native AMD64 and ARM64. PR #198's exact main commit
   passed the next disposable subgate on both architectures: two owned IPv4
   Wintun interfaces and one owned non-default `/24` baseline route prove a
   connected UDP socket works before exact `/32` activation, then require either
   uninterrupted baseline delivery or an active-probe failure followed by
   owned-route removal and a successful retry on the same socket. Captured
   requests must have a valid IPv4 header checksum and either a valid UDP
   checksum or IPv4's permitted zero UDP checksum; every acquired route and
   address reaches verified cleanup on early failure. This closes only the
   first IPv4 UDP subgate. PR #200 adds a separate real
   TCP-stream gate with a checksum-valid synthetic handshake, activation
   exchange, fail-closed exact-route rollback if the established stream reaches
   capture, retransmission recovery, and an unconditional same-stream
   post-removal exchange. Its qualified code head passed native AMD64 and ARM64
   twice plus required CI and audit; the exact merge commit then passed native
   AMD64 and ARM64, required CI, packaged lifecycle, and audit. The TCP gate is
   closed. The bounded crash-safe capture-removal candidate now isolates capture
   ownership in one exact child process, publishes readiness only from the active
   probe, terminates only the retained child handle, and requires bounded adapter,
   address, and `/32` absence plus exact baseline recovery. PR #202 head passed
   that proof on native AMD64 and ARM64 plus required CI, packaged lifecycle,
   and audit. Exact merge commit `ebe9f9c70b378f688badf6ba35cd96dd200d0bb4`
   repeated every gate successfully, so abrupt capture-owner termination is
   closed. The next candidate uses a separately spawned exact child as an
   independent VPN-like network owner: it retains `198.18.0.2/32` and one
   non-default public `/24` before, during, and after the parent's separate
   exact capture route. The parent must prove the child and all of its network
   resources remain unchanged through activation, recovery, and Slipstream
   capture cleanup; only then may the child remove its own resources. PR #204
   exact merge commit `8c1addbcfeb93f6cbd64cac07b29b98f7aae4bbb` passed this
   proof on native AMD64 and ARM64 plus required CI, packaged lifecycle, and
   audit. This deliberately qualifies one independently owned route case, not
   every physical, full-tunnel, split, or per-app vendor VPN.
   Never add a default route or change system DNS, proxy, PAC, or VPN settings.
5. After that feasibility gate, freeze a versioned pure packet-to-flow
   forwarding contract across the isolated capture, ingress, and connector
   boundaries. It must bound TCP/UDP flow ownership, backpressure,
   half-close/reset, timeout, route-class dispatch, and cleanup without native
   effects or production-host composition. Only after that contract passes,
   select a bounded userspace IPv4/IPv6 and TCP/UDP stack and bridge its flows
   to local-bypass, direct, and geo-exit backends through the shared policy and
   recovery contracts. Discord and YouTube remain local-only.
   PR #206 exact merge commit
   `e8cb475fc65a375d0dd57f757e2f5bc575a4fcde` implements the pure v1 contract
   and passed required CI, packaged lifecycle, and audit. The separate native
   AMD64/ARM64 workflow kept the existing Wintun regression gates green but
   does not execute `packet_flow_contract`; disposable native packet-flow and
   backend qualification therefore remain open. The contract keeps native
   effects, userspace stack selection, and production-host composition closed.
   Its packet path
   consumes registry ownership, updates only one bounded flow, retains unique
   capture and data-plane owners, preserves the capture-v3 destination port,
   admits only a binding minted from the still-opening accepted data-plane
   session, revalidates that same current session at backend opening, and
   resumes partial effect batches from an exact cursor. A reused request ID
   rejected by a retained owner cancels only its exact new data-plane session.
   The bounded selection gate now pins `smoltcp 0.13.1` in an isolated Rust
   1.91 evaluation crate. A deterministic fake Layer 3 link proves dual-stack
   TCP, UDP below the IPv6 MTU, IPv4 fragmentation/reassembly, dual-stack UDP
   checksum rejection, and fixed frame/socket/reassembly bounds without
   linking the dependency into the Windows adapter or production host.
   Oversized IPv6 output is explicitly fail-closed because the selected version
   does not emit IPv6 fragments. Source review and an executable raw-fragment
   test also prove that `smoltcp 0.13.1` does not natively reassemble IPv6
   Fragment Header input despite exposing the header type and feature flag.
   Frozen selection v1 remains unchanged. A separate additive fragment-input
   v1 contract qualifies an effect-free pre-stack normalizer: it accepts only
   a Fragment Header immediately after the IPv6 base header, reconstructs exact
   in-order and out-of-order packets inside fixed assembly, payload,
   fragment-count, and timeout bounds, processes RFC 6946 atomic fragments
   without touching reassembly state, rejects overlap and conflicts, and
   delivers a completed UDP packet to the selected stack with its original
   source endpoint. An additive test-only capture-fragment contract now runs
   frozen capture v4 classification before fragment state, binds each ordinary
   assembly to one exact capture generation, flow, tuple, transport, ports,
   and policy result, and expires it at the earlier evidence or fragment
   deadline. Capture v4 therefore limits composed state to five seconds.
   Direct passthrough and mismatched input allocate nothing; cross-flow
   identification collisions cannot evict an owner; atomic fragments remain
   stateless. Native packet effects and production composition remain closed.
   Capture v4 and userspace-flow-binding v1 now close the immutable original
   five-tuple gap without mutating frozen capture v3 or packet-flow v1. The
   binding distinguishes the original client source from the admitted outbound
   egress source and requires exact generation, flow ID, transport,
   destination address/port, IP family, active policy, and expiry agreement.
   It retains that exact admission capability so a separately valid same-key
   destination or request cannot open the byte owner. Opening requires the
   complete reducer-issued backend command set and must exactly equal a fresh
   reduction from its supplied full predecessor. It does not instantiate
   the selected stack. Userspace byte-owner v1 requires every later payload or
   active reconciliation transition to equal a fresh reduction from its full
   predecessor and configuration while preserving that complete admission
   capability. A bounded exact full-registry cursor also advances on unrelated
   transitions, so stale target-only state cannot roll back another flow, and now
   retains actual payload by exact flow, direction, sequence, and length only
   when the caller supplies the exact last packet-flow predecessor and the
   resulting queue grows by the declared length. Every retained frame also
   requires forwarding authorization from that transition. Its bounded
   directional queues survive delayed backend readiness but cannot execute
   until `BackendReady` authorizes the client queue one-to-one; failed injected
   effects retain only the uncommitted suffix, successful effects produce exact
   `Forwarded` events only after preflighting them against the current full
   registry and its global monotonic watermark, and a terminal final
   acknowledgement releases the empty owner in the same commit even if bounded
   terminal history immediately prunes it. Generic reconciliation cannot
   accept `Forwarded` for a retained owner and bypass the effect. Ordinary
   terminal cleanup is exact-flow scoped, and explicit generation retirement
   is high-watermark bounded. Before either cleanup releases bytes, its
   transition must exactly equal a fresh reduction from the supplied full
   registry, including unrelated-flow progress. A separate test-only
   effect-evaluation crate now composes that owner with pinned `smoltcp 0.13.1`
   through a deterministic in-memory Layer 3 pair. It proves exact IPv4/IPv6
   TCP/UDP delivery in both directions, original tuple use, and retry after a
   pre-mutation injected failure without changing either frozen predecessor or
   linking the stack into the Windows adapter. A second additive effect-only
   harness now composes bounded IPv6 fragment input with versioned capture
   evidence while keeping both frozen predecessors unchanged. A third additive
   contract transfers one exact client frame atomically from byte-owner v1 into
   a bounded native connector queue. Numeric loopback TCP proves exact suffix
   retention after partial progress and complete retention after a
   failure-before-progress; numeric loopback UDP proves one complete datagram.
   Exact flow key, backend, and transport identity are revalidated before every
   write, and the route edge rejects Geph for Discord, YouTube, and UDP. An
   additive composition now proves selected-stack output reaches that exact
   connector queue and that bounded native backend reads are retained until the
   selected stack accepts one complete frame. Reader and writer flow and backend
   identity are revalidated before mutation. The reverse queue starts at
   packet-flow v1 sequence 1, rejects stale or skipped sequence before native
   read, and discards oversized UDP datagrams without advancing sequence.
   Native read or selected-stack failure retains the retryable boundary on its
   current owner. The current subgate makes every packet-flow and composition
   predecessor trigger the existing disposable Windows matrix. Each exact
   native AMD64/ARM64 runner executes the full packet-flow contract and
   stack/connector suite before its existing real Wintun lifecycle,
   capture/injection, coexistence, and cleanup proofs. Subsequent additive gates
   now prove IPv4 and IPv6 UDP plus IPv4 TCP from real OS sockets through
   Wintun and the selected stack with exact cleanup.
6. Freeze a read-only Windows route-change observer and qualify native
   exact-route churn on disposable AMD64 and ARM64. A later observed route
   change must invalidate the active transition token; cleanup must remove only
   the two test-owned exact routes and restore the original route identity.
   Done in PR #269; exact-main native run `30490498603`, CI `30490498586`, and
   audit `30490498662` passed on
   `66f0bb697aa60b4387d4e4544d6ea06d2fffbae5`.
7. Qualify architecture-dependent binaries, service configuration, packet
   contracts, and cleanup on native disposable AMD64 and ARM64 Windows.
   Qualify each physical power-state transaction on at least one disposable
   native Windows host matching the selected artifact architecture; require a
   second physical architecture only when the behavior depends on its hardware,
   driver, or ABI rather than the shared Windows SCM and lifecycle contract.
   The first bounded subgate now reuses one exact owned Wintun
   name across capture generations 1 and 2 only after proving the first
   generation's route, address, session, and adapter absent, with identical
   system-route evidence before, between, and after both cycles. It passed in
   PR #271 and exact-main native run `30494843668` on
   `3a26653a2b221d757834cdb8ceb53f95c4589906`. Driver install/removal and
   production composition remain outside this subgate; the other resilience
   scenarios above remain open. The following bounded subgate freezes
   service-generation recovery as the update/uninstall prerequisite: generation
   1 must leave its exact SCM registration, payload, and active-install record
   absent before the same owned service name and runtime root may admit a
   byte-distinct generation 2. Native AMD64/ARM64 qualification must preserve
   an independent owner and end with exact absence; it does not yet add an
   in-place updater or production-host networking. Done in PR #273;
   exact-main native run `30497886810`, CI `30497886818`, and audit
   `30497886814` passed on
   `7f265549d727db93b8c0a7861808cc5f59784527`. The following bounded subgate
   applied that invariant to two byte-distinct copies of the real production
   service host through its public `manage install/uninstall` CLI. It proved
   executable-derived identity, active owner and durable records, exact
   intermediate absence, generation-2 reuse, independent-owner preservation,
   and exact terminal absence on native AMD64 and ARM64 without composing
   production networking. Done in PR #275; exact-main native run
   `30501851242`, CI `30501851261`, and audit `30501851254` passed on
   `ae4d47efdf8b3d15f5242eb767a809b5c775e75e`. The following bounded
   subgate proved exact real-host crash recovery, PID-reuse-safe replacement,
   repeated-recovery idempotence, independent-owner preservation, crash-budget
   reset, and exact uninstall through the public CLI. The evidence boundary is
   defined in
   [RESILIENCE.md](RESILIENCE.md#windows-production-host-evidence).
   Done in PR #277; exact-main native run
   `30505427268`, CI `30505427291`, and audit `30505427304` passed on
   `0ed37e7b828bb642700d6191e10206061c27c525`. The next bounded subgate is
   reboot admission: registration must use automatic start, SCM configuration
   must be revalidated before install/start/recovery (including no-change
   paths) and boot worker activation. The controller-owned initial start may
   precede the post-readiness active-install commit only through its exact
   managed-start marker; an unmarked automatic boot still requires the commit.
   Durable stopped intent must remain stopped when SCM starts the service,
   unknown evidence and injected configuration drift must fail closed, and
   exact stop/uninstall cleanup must remain available. Native AMD64/ARM64
   qualification is required. This is
   only a prerequisite; a physical reboot, post-boot readiness, sleep/wake,
   full updater/uninstall orchestration, and broader external network-tool
   coexistence remain open. Reboot admission is complete in PR #279:
   exact-main native run `30511021761`, CI `30511021763`, and audit
   `30511021766` passed on `0d4bf269a3261c5f8263da051de805e32b8f030f`.
   The next bounded gate is a physical reboot with post-boot readiness and
   exact cleanup evidence, still without production networking composition.
   Its versioned harness is now two-phase: `prepare` proves committed
   automatic-start readiness and atomically records exact pre-boot evidence
   without rebooting; after an explicit real restart, `resume` requires a
   changed Windows boot identity, a matching process created during that boot,
   unchanged independent sentinel and read-only DNS/proxy/PAC snapshot, then
   exact uninstall and terminal product absence. Static native CI parses and
   freezes the harness but cannot claim the physical result. The first runtime
   qualification must execute on the disposable Parallels Windows 11 host.
   Complete in PR #287 after native AMD64/ARM64 run `30554494634`: exact-main
   ARM64 artifact `8764371538` passed the two-phase transaction from a clean
   Parallels snapshot. A real restart changed boot identity and service PID,
   the replacement service belonged to the new boot, the read-only
   DNS/proxy/PAC snapshot and independent sentinel remained unchanged, and
   exact uninstall reached terminal absence. This proves the physical ARM64
   transaction together with native AMD64/ARM64 release-host preflight; it does
   not claim a physical AMD64 reboot. The next bounded gates are
   production-host sleep/wake recovery and full updater/uninstall
   orchestration, still without production networking composition.
   The [Windows diagnostics](../crates/slipstream-windows-adapter/README.md#windows-diagnostics)
   and [sleep/wake test](RESILIENCE.md#windows-sleep-and-wake) cover the first
   of these. An attended service run on a sleep-capable host remains open.
8. Compose packet effects into the production SCM host only after every earlier
   gate is green and teardown proves no adapter, route, process, or durable
   ownership residue.

Resolver choice, local/geo backend implementation, and installer UI remain
outside the current admission PR.

## M5 - Packet-Level Capabilities

Only after adapters stabilize:

- bounded DNS-observed host/IP evidence;
- scoped QUIC/UDP handling;
- Discord voice classification;
- forged RST detection;
- target-specific MSS clamp;
- relay fallback for proven IP null-route cases.

No global UDP/443 block, broad IP guessing, or manual strategy picker.

## M6 - Reusable Adaptive Bypass Module (Deferred)

User-requested direction, recorded 2026-10-25. Start only after the
cross-platform Slipstream app is ready on its supported target platforms and
the current reliability and delivery work is complete. This is not a dependency
of the current release; no extraction or public SDK work starts now.

- Make adaptive bypass available as a module that third-party VPN clients can
  integrate. Reuse the tested core and platform adapters instead of maintaining
  a separate routing implementation.
- Define a versioned integration API and prove a working reference integration
  before promising compatibility with other VPNs. Host clients must retain
  explicit control over their own routing and lifecycle.
- Credit Slipstream as the source of the technology, with a visible name and
  project link in integrating applications. Before distribution, decide the
  attribution, branding and licensing terms separately; the existing license
  is unchanged by this roadmap entry.

Purpose: let other clients use the adaptive approach and help their users
discover Slipstream. Platform scope and dates remain subject to the app's
native feasibility and qualification gates.

## Milestone Checks

- Unit tests and cross-language golden vectors.
- Deterministic data-plane traffic contracts through the production handler,
  asserting both the required and prohibited route backends.
- Fake DNS/SOCKS/TLS endpoints for stall, reset, empty response, and partial
  payload.
- PF sentinel and process-ownership integration tests.
- Install/update/uninstall integration test.
- Safari, Chrome, Discord, YouTube, OpenAI files/billing, Telegram, and Steam
  Store smoke matrix.
- Sleep/wake and network-change soak.
- Assertion that Discord and YouTube never appear in Geph route events.
