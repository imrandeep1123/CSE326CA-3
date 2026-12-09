"use strict";

(function () {

    /* ===== CONFIG ===== */

    var CAPACITY = 45;                       /* seats per sport/date/time slot */
    var MAX_PLAYERS = 30;                    /* max seats one booking can take */
    var IDLE_LIMIT = 30 * 60 * 1000;         /* auto logout after 30 min idle */
    var MAX_ATTEMPTS = 5;                    /* failed logins before lockout */
    var LOCK_MS = 5 * 60 * 1000;             /* lockout length */
    var PBKDF2_ITERATIONS = 150000;
    var MAX_DAYS_AHEAD = 90;

    var SPORTS = ["Cricket", "Football", "Basketball", "Badminton", "Tennis", "Hockey"];
    var TIME_SLOTS = ["8 AM - 9 AM", "9 AM - 10 AM", "10 AM - 11 AM", "4 PM - 5 PM", "5 PM - 6 PM", "6 PM - 7 PM"];
    var LEVELS = ["Beginner", "Intermediate", "Advanced"];

    var NAME_RE = /^[\p{L}][\p{L} .'\-]{1,59}$/u;
    var EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]{2,}$/;
    var PHONE_RE = /^\+?[0-9][0-9 \-]{6,17}$/;
    var CITY_RE = /^[\p{L}][\p{L} .'\-]{0,49}$/u;

    function $(id) { return document.getElementById(id); }


    /* ===== SAFE STORAGE ===== */

    function readJSON(key, fallback) {
        try {
            var value = JSON.parse(localStorage.getItem(key));
            return value === null || value === undefined ? fallback : value;
        } catch (e) {
            return fallback;
        }
    }

    function writeJSON(key, value) {
        try {
            localStorage.setItem(key, JSON.stringify(value));
            return true;
        } catch (e) {
            return false;
        }
    }

    function getUsers() {
        var users = readJSON("users", []);
        return Array.isArray(users) ? users : [];
    }

    function saveUsers(users) { writeJSON("users", users); }

    function getBookings() {
        var bookings = readJSON("bookings", []);
        return Array.isArray(bookings) ? bookings : [];
    }

    function saveBookings(bookings) { writeJSON("bookings", bookings); }


    /* ===== PASSWORD HASHING (PBKDF2 + random salt) ===== */

    var encoder = new TextEncoder();

    function bytesToHex(buffer) {
        return Array.from(new Uint8Array(buffer)).map(function (b) {
            return b.toString(16).padStart(2, "0");
        }).join("");
    }

    function hexToBytes(hex) {
        var out = new Uint8Array(hex.length / 2);
        for (var i = 0; i < out.length; i++) {
            out[i] = parseInt(hex.substr(i * 2, 2), 16);
        }
        return out;
    }

    function newSalt() {
        return bytesToHex(crypto.getRandomValues(new Uint8Array(16)));
    }

    function derive(password, saltHex, iterations) {
        return crypto.subtle.importKey("raw", encoder.encode(password), "PBKDF2", false, ["deriveBits"])
            .then(function (key) {
                return crypto.subtle.deriveBits(
                    { name: "PBKDF2", salt: hexToBytes(saltHex), iterations: iterations, hash: "SHA-256" },
                    key, 256);
            })
            .then(bytesToHex);
    }

    function safeEqual(a, b) {
        if (typeof a !== "string" || typeof b !== "string" || a.length !== b.length) return false;
        var diff = 0;
        for (var i = 0; i < a.length; i++) diff |= a.charCodeAt(i) ^ b.charCodeAt(i);
        return diff === 0;
    }

    function verifyPassword(user, password) {
        if (user.hash && user.salt) {
            return derive(password, user.salt, user.iterations || PBKDF2_ITERATIONS)
                .then(function (hash) { return safeEqual(hash, user.hash); });
        }
        /* accounts created by the older version stored the password as plain text */
        if (typeof user.password === "string") {
            return Promise.resolve(safeEqual(user.password, password));
        }
        return Promise.resolve(false);
    }

    function applyPassword(user, password) {
        var salt = newSalt();
        return derive(password, salt, PBKDF2_ITERATIONS).then(function (hash) {
            user.salt = salt;
            user.iterations = PBKDF2_ITERATIONS;
            user.hash = hash;
            delete user.password;
        });
    }

    function passwordScore(password) {
        var score = 0;
        if (password.length >= 8) score++;
        if (/[a-z]/.test(password) && /[A-Z]/.test(password)) score++;
        if (/[0-9]/.test(password)) score++;
        if (/[^A-Za-z0-9]/.test(password) || password.length >= 12) score++;
        return score;
    }

    function passwordProblem(password) {
        if (password.length < 8) return "Password must be at least 8 characters.";
        if (!/[a-z]/.test(password) || !/[A-Z]/.test(password)) return "Password needs upper-case and lower-case letters.";
        if (!/[0-9]/.test(password)) return "Password needs at least one number.";
        return "";
    }

    function showStrength(meterId, password, textId) {
        var meter = $(meterId);
        var score = password ? Math.max(1, passwordScore(password)) : 0;
        meter.className = "strength" + (score ? " s" + score : "");
        if (textId) {
            var labels = ["At least 8 characters with upper-case, lower-case and a number.", "Weak password.", "Fair password.", "Good password.", "Strong password."];
            $(textId).textContent = labels[score];
        }
    }


    /* ===== SESSION (cleared when the tab closes, expires when idle) ===== */

    var lastTouch = 0;

    function startSession(email) {
        try {
            sessionStorage.setItem("sh_session", JSON.stringify({ email: email, last: Date.now() }));
        } catch (e) { /* ignore */ }
    }

    function endSession() {
        try { sessionStorage.removeItem("sh_session"); } catch (e) { /* ignore */ }
    }

    function touchSession() {
        var now = Date.now();
        if (now - lastTouch < 15000) return;
        lastTouch = now;
        try {
            var session = JSON.parse(sessionStorage.getItem("sh_session"));
            if (session && session.email) {
                session.last = now;
                sessionStorage.setItem("sh_session", JSON.stringify(session));
            }
        } catch (e) { /* ignore */ }
    }

    function getCurrentUser() {
        var session;
        try { session = JSON.parse(sessionStorage.getItem("sh_session")); } catch (e) { session = null; }
        if (!session || typeof session.email !== "string") return null;
        if (Date.now() - session.last > IDLE_LIMIT) {
            endSession();
            return null;
        }
        return getUsers().find(function (u) { return u.email === session.email; }) || null;
    }


    /* ===== LOGIN ATTEMPT LIMITING ===== */

    function getAttempts() {
        var all = readJSON("sh_attempts", {});
        return all && typeof all === "object" ? all : {};
    }

    function lockRemaining(email) {
        var rec = getAttempts()[email];
        if (!rec || !rec.lockUntil) return 0;
        return Math.max(0, rec.lockUntil - Date.now());
    }

    function recordFailure(email) {
        var all = getAttempts();
        var rec = all[email] || { count: 0, lockUntil: 0 };
        rec.count += 1;
        if (rec.count >= MAX_ATTEMPTS) {
            rec.lockUntil = Date.now() + LOCK_MS;
            rec.count = 0;
        }
        all[email] = rec;
        writeJSON("sh_attempts", all);
    }

    function clearFailures(email) {
        var all = getAttempts();
        delete all[email];
        writeJSON("sh_attempts", all);
    }


    /* ===== UI HELPERS ===== */

    var notificationTimer;

    function showNotification(message, isError) {
        var box = $("notification");
        $("notificationMessage").textContent = message;
        $("notificationIcon").className = isError ? "fa-solid fa-circle-exclamation" : "fa-solid fa-circle-check";
        box.classList.toggle("error", !!isError);
        box.classList.add("show");
        clearTimeout(notificationTimer);
        notificationTimer = setTimeout(function () { box.classList.remove("show"); }, 3500);
    }

    function setError(id, message) { $(id).textContent = message || ""; }

    function make(tag, className, text) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined) node.textContent = text;
        return node;
    }

    function todayString() {
        var d = new Date();
        return d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0");
    }

    function formatDate(dateStr) {
        var d = new Date(dateStr + "T00:00:00");
        if (isNaN(d.getTime())) return dateStr;
        return d.toLocaleDateString(undefined, { weekday: "short", day: "numeric", month: "short", year: "numeric" });
    }

    function validDateString(value) {
        if (!/^\d{4}-\d{2}-\d{2}$/.test(value)) return false;
        return !isNaN(new Date(value + "T00:00:00").getTime());
    }

    function setLoggedIn(isIn) {
        document.body.classList.toggle("logged-in", isIn);
        document.body.classList.toggle("logged-out", !isIn);
    }

    function setBusy(buttonId, busy) { $(buttonId).disabled = busy; }


    /* ===== NAVIGATION ===== */

    function hideAllPages() {
        document.querySelectorAll(".page").forEach(function (page) {
            page.classList.remove("active-page");
        });
    }

    function showAuthPage(pageId) {
        hideAllPages();
        $(pageId).classList.add("active-page");
        setError("loginError", "");
        setError("registerError", "");
    }

    function showPage(pageId) {
        if (!getCurrentUser()) {
            forceLogout("Please log in to continue.");
            return;
        }

        hideAllPages();
        $(pageId).classList.add("active-page");

        document.querySelectorAll("#mainNav a[data-nav]").forEach(function (link) {
            link.classList.toggle("active", link.getAttribute("data-nav") === pageId);
        });

        if (pageId === "dashboard") updateDashboard();
        if (pageId === "bookings") displayBookings();
        if (pageId === "profile") displayProfile();
        if (pageId === "book") prepareBookingForm();

        closeMenu();
        window.scrollTo({ top: 0, behavior: "smooth" });
    }

    function closeMenu() {
        $("mainNav").classList.remove("open");
        $("menuToggle").setAttribute("aria-expanded", "false");
    }

    function logout() {
        endSession();
        setLoggedIn(false);
        showAuthPage("login");
        showNotification("You have logged out successfully.");
    }

    function forceLogout(message) {
        endSession();
        setLoggedIn(false);
        showAuthPage("login");
        if (message) showNotification(message, true);
    }


    /* ===== REGISTER ===== */

    $("registerPassword").addEventListener("input", function () {
        showStrength("registerStrength", this.value, "registerStrengthText");
    });

    $("registerForm").addEventListener("submit", function (event) {
        event.preventDefault();
        setError("registerError", "");

        var name = $("registerName").value.trim().replace(/\s+/g, " ");
        var email = $("registerEmail").value.trim().toLowerCase();
        var password = $("registerPassword").value;
        var confirm = $("registerConfirm").value;

        if (!NAME_RE.test(name)) return setError("registerError", "Enter a valid name (letters, spaces, . ' - only).");
        if (!EMAIL_RE.test(email) || email.length > 100) return setError("registerError", "Enter a valid email address.");

        var problem = passwordProblem(password);
        if (problem) return setError("registerError", problem);
        if (password !== confirm) return setError("registerError", "Passwords do not match.");

        var users = getUsers();
        if (users.some(function (u) { return u.email === email; })) {
            return setError("registerError", "This email is already registered.");
        }

        var user = {
            name: name,
            email: email,
            phone: "",
            city: "",
            favSport: "",
            level: "",
            bio: "",
            joined: new Date().toISOString()
        };

        setBusy("registerSubmit", true);
        applyPassword(user, password).then(function () {
            users.push(user);
            saveUsers(users);
            $("registerForm").reset();
            showStrength("registerStrength", "", "registerStrengthText");
            showAuthPage("login");
            showNotification("Registration successful! Please login.");
        }).catch(function () {
            setError("registerError", "Could not create the account in this browser. Please use a secure (https or localhost) page.");
        }).then(function () {
            setBusy("registerSubmit", false);
        });
    });


    /* ===== LOGIN ===== */

    $("loginForm").addEventListener("submit", function (event) {
        event.preventDefault();
        setError("loginError", "");

        var email = $("loginEmail").value.trim().toLowerCase();
        var password = $("loginPassword").value;

        if (!EMAIL_RE.test(email) || !password) {
            return setError("loginError", "Enter your email and password.");
        }

        var wait = lockRemaining(email);
        if (wait > 0) {
            return setError("loginError", "Too many failed attempts. Try again in " + Math.ceil(wait / 60000) + " minute(s).");
        }

        var user = getUsers().find(function (u) { return u.email === email; });
        var check = user ? verifyPassword(user, password) : Promise.resolve(false);

        setBusy("loginSubmit", true);
        check.then(function (ok) {
            if (!ok) {
                recordFailure(email);
                setError("loginError", "Invalid email or password.");
                return;
            }

            clearFailures(email);

            /* upgrade old plain-text accounts to a hashed password */
            var upgrade = Promise.resolve();
            if (!user.hash) {
                upgrade = applyPassword(user, password).then(function () {
                    saveUsers(getUsers().map(function (u) { return u.email === user.email ? user : u; }));
                });
            }

            return upgrade.then(function () {
                startSession(user.email);
                setLoggedIn(true);
                $("loginForm").reset();
                showPage("dashboard");
                showNotification("Login successful! Welcome to SportsHub.");
            });
        }).catch(function () {
            setError("loginError", "Login is not available here. Open the site over https or localhost.");
        }).then(function () {
            setBusy("loginSubmit", false);
        });
    });


    /* ===== BOOKING HELPERS ===== */

    function bookingKey(b) { return b.date + "|" + TIME_SLOTS.indexOf(b.time); }

    function userBookings(user) {
        return getBookings().filter(function (b) { return b.email === user.email; })
            .sort(function (a, b) { return bookingKey(a) < bookingKey(b) ? -1 : 1; });
    }

    function isUpcoming(booking) { return booking.date >= todayString(); }

    function seatsLeft(sport, date, time) {
        var taken = getBookings().filter(function (b) {
            return b.sport === sport && b.date === date && b.time === time;
        }).reduce(function (sum, b) { return sum + (parseInt(b.players, 10) || 1); }, 0);
        return Math.max(0, CAPACITY - taken);
    }


    /* ===== DASHBOARD ===== */

    function updateDashboard() {
        var user = getCurrentUser();
        if (!user) return;

        $("welcomeMessage").textContent = "Welcome, " + user.name + "!";

        var mine = userBookings(user);
        var upcoming = mine.filter(isUpcoming);

        $("dashboardBookings").textContent = mine.length;
        $("dashboardUpcoming").textContent = upcoming.length;

        var box = $("nextBooking");
        box.textContent = "";
        if (upcoming.length) {
            var next = upcoming[0];
            var strong = make("strong", "", "Next booking: ");
            box.appendChild(strong);
            box.appendChild(document.createTextNode(next.sport + " on " + formatDate(next.date) + ", " + next.time));
        }
    }


    /* ===== FACILITIES ===== */

    function selectSport(sportName) {
        showPage("book");
        if (SPORTS.indexOf(sportName) !== -1) {
            $("sport").value = sportName;
            updateSlotInfo();
        }
    }


    /* ===== BOOKING FORM ===== */

    function setDateLimits() {
        var d = new Date();
        d.setDate(d.getDate() + MAX_DAYS_AHEAD);
        var max = d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0");
        $("bookingDate").min = todayString();
        $("bookingDate").max = max;
    }

    function prepareBookingForm() {
        var user = getCurrentUser();
        setDateLimits();
        setError("bookingError", "");
        if (user && !$("bookingName").value) $("bookingName").value = user.name;
        updateSlotInfo();
    }

    function updateSlotInfo() {
        var sport = $("sport").value;
        var date = $("bookingDate").value;
        var time = $("bookingTime").value;
        var info = $("slotInfo");
        var players = $("players");

        players.max = MAX_PLAYERS;

        if (!sport || !date || !time) {
            info.className = "slot-info";
            info.textContent = "Choose a sport, date and time to see available seats.";
            return;
        }

        var left = seatsLeft(sport, date, time);

        if (left === 0) {
            info.className = "slot-info full";
            info.textContent = "All booked - no seats left in this slot. Please choose another time or date.";
            return;
        }

        players.max = Math.min(MAX_PLAYERS, left);
        info.className = "slot-info " + (left <= 10 ? "low" : "ok");
        info.textContent = left + " of " + CAPACITY + " seats left in this slot.";
    }

    ["sport", "bookingDate", "bookingTime"].forEach(function (id) {
        $(id).addEventListener("change", updateSlotInfo);
    });

    $("bookingForm").addEventListener("submit", function (event) {
        event.preventDefault();
        setError("bookingError", "");

        var user = getCurrentUser();
        if (!user) return forceLogout("Your session has expired. Please log in again.");

        var bookingName = $("bookingName").value.trim().replace(/\s+/g, " ");
        var sport = $("sport").value;
        var date = $("bookingDate").value;
        var time = $("bookingTime").value;
        var players = parseInt($("players").value, 10);

        if (!NAME_RE.test(bookingName)) return setError("bookingError", "Enter a valid name for the booking.");
        if (SPORTS.indexOf(sport) === -1) return setError("bookingError", "Please choose a sport.");
        if (!validDateString(date)) return setError("bookingError", "Please choose a valid date.");
        if (TIME_SLOTS.indexOf(time) === -1) return setError("bookingError", "Please choose a time slot.");
        if (!(players >= 1 && players <= MAX_PLAYERS)) return setError("bookingError", "Players must be between 1 and " + MAX_PLAYERS + ".");

        var today = todayString();
        var d = new Date(); d.setDate(d.getDate() + MAX_DAYS_AHEAD);
        var maxDate = d.getFullYear() + "-" + String(d.getMonth() + 1).padStart(2, "0") + "-" + String(d.getDate()).padStart(2, "0");
        if (date < today) return setError("bookingError", "Please select today or a future date.");
        if (date > maxDate) return setError("bookingError", "Bookings open up to " + MAX_DAYS_AHEAD + " days ahead.");

        var bookings = getBookings();

        /* one booking per person per slot */
        var already = bookings.some(function (b) {
            return b.email === user.email && b.sport === sport && b.date === date && b.time === time;
        });
        if (already) return setError("bookingError", "You already have a booking for this slot.");

        var left = seatsLeft(sport, date, time);
        if (left === 0) return setError("bookingError", "All booked - no seats left in this slot.");
        if (players > left) return setError("bookingError", "Only " + left + " seat(s) left in this slot.");

        bookings.push({
            id: Date.now() + "-" + bytesToHex(crypto.getRandomValues(new Uint8Array(4))),
            name: bookingName,
            email: user.email,
            sport: sport,
            date: date,
            time: time,
            players: players,
            created: new Date().toISOString()
        });

        saveBookings(bookings);

        $("bookingForm").reset();
        showPage("bookings");
        showNotification("Your booking has been confirmed successfully!");
    });


    /* ===== MY BOOKINGS ===== */

    function buildBookingCard(booking, past) {
        var card = make("div", "booking-card" + (past ? " past" : ""));

        var heading = make("h3", "", booking.sport);
        heading.appendChild(make("span", "badge" + (past ? " grey" : ""), past ? "Completed" : "Upcoming"));
        card.appendChild(heading);

        card.appendChild(make("p", "", "Name: " + booking.name));
        card.appendChild(make("p", "", "Date: " + formatDate(booking.date)));
        card.appendChild(make("p", "", "Time: " + booking.time));
        card.appendChild(make("p", "", "Players: " + booking.players));

        if (!past) {
            var cancel = make("button", "", "Cancel Booking");
            cancel.type = "button";
            cancel.setAttribute("data-cancel", String(booking.id));
            card.appendChild(cancel);
        }
        return card;
    }

    function displayBookings() {
        var user = getCurrentUser();
        if (!user) return;

        var wrapper = $("bookingList");
        wrapper.textContent = "";

        var mine = userBookings(user);

        if (mine.length === 0) {
            var empty = make("div", "no-bookings");
            empty.appendChild(make("h3", "", "No Bookings Found"));
            empty.appendChild(make("p", "", "You have not booked any sports facility yet."));
            var go = make("button", "", "Explore Facilities");
            go.type = "button";
            go.setAttribute("data-nav", "facilities");
            empty.appendChild(go);
            wrapper.appendChild(empty);
            return;
        }

        var upcoming = mine.filter(isUpcoming);
        var past = mine.filter(function (b) { return !isUpcoming(b); }).reverse();

        function addGroup(title, list, isPast) {
            if (!list.length) return;
            wrapper.appendChild(make("h2", "booking-group-title", title + " (" + list.length + ")"));
            var grid = make("div", "booking-list");
            list.forEach(function (b) { grid.appendChild(buildBookingCard(b, isPast)); });
            wrapper.appendChild(grid);
        }

        addGroup("Upcoming", upcoming, false);
        addGroup("Past", past, true);
    }

    function cancelBooking(bookingId) {
        var user = getCurrentUser();
        if (!user) return forceLogout("Your session has expired. Please log in again.");

        if (!window.confirm("Cancel this booking?")) return;

        /* a user can only cancel their own booking */
        var updated = getBookings().filter(function (b) {
            return !(String(b.id) === bookingId && b.email === user.email);
        });

        saveBookings(updated);
        displayBookings();
        updateDashboard();
        showNotification("Booking cancelled successfully.");
    }


    /* ===== PROFILE ===== */

    function displayProfile() {
        var user = getCurrentUser();
        if (!user) return;

        var mine = userBookings(user);
        var upcoming = mine.filter(isUpcoming).length;

        $("profileAvatar").textContent = (user.name.trim().charAt(0) || "U").toUpperCase();
        $("profileName").textContent = user.name;
        $("profileEmail").textContent = user.email;
        $("profileBadge").textContent = user.level ? user.level + " player" : "Member";
        $("profileJoined").textContent = user.joined
            ? new Date(user.joined).toLocaleDateString(undefined, { month: "long", year: "numeric" })
            : "-";
        $("profilePhoneView").textContent = user.phone || "Phone not added";
        $("profileCityView").textContent = user.city || "City not added";
        $("profileSportView").textContent = user.favSport ? "Favourite: " + user.favSport : "No favourite sport yet";

        $("profileTotal").textContent = mine.length;
        $("profileUpcoming").textContent = upcoming;
        $("profilePast").textContent = mine.length - upcoming;

        $("profileNameInput").value = user.name;
        $("profileEmailInput").value = user.email;
        $("profilePhone").value = user.phone || "";
        $("profileCity").value = user.city || "";
        $("profileSport").value = user.favSport || "";
        $("profileLevel").value = user.level || "";
        $("profileBio").value = user.bio || "";
        $("bioCounter").textContent = (user.bio || "").length + "/200";

        ["profileError", "passwordError", "deleteError"].forEach(function (id) { setError(id, ""); });
    }

    $("profileBio").addEventListener("input", function () {
        $("bioCounter").textContent = this.value.length + "/200";
    });

    $("profileForm").addEventListener("submit", function (event) {
        event.preventDefault();
        setError("profileError", "");

        var user = getCurrentUser();
        if (!user) return forceLogout("Your session has expired. Please log in again.");

        var name = $("profileNameInput").value.trim().replace(/\s+/g, " ");
        var phone = $("profilePhone").value.trim();
        var city = $("profileCity").value.trim();
        var sport = $("profileSport").value;
        var level = $("profileLevel").value;
        var bio = $("profileBio").value.trim();

        if (!NAME_RE.test(name)) return setError("profileError", "Enter a valid name.");
        if (phone && !PHONE_RE.test(phone)) return setError("profileError", "Enter a valid phone number (digits, spaces, + and - only).");
        if (city && !CITY_RE.test(city)) return setError("profileError", "Enter a valid city name.");
        if (sport && SPORTS.indexOf(sport) === -1) return setError("profileError", "Choose a valid sport.");
        if (level && LEVELS.indexOf(level) === -1) return setError("profileError", "Choose a valid skill level.");
        if (bio.length > 200) return setError("profileError", "About me must be 200 characters or fewer.");

        var users = getUsers().map(function (u) {
            if (u.email !== user.email) return u;
            u.name = name;
            u.phone = phone;
            u.city = city;
            u.favSport = sport;
            u.level = level;
            u.bio = bio;
            return u;
        });

        saveUsers(users);
        displayProfile();
        showNotification("Profile updated successfully.");
    });

    $("newPassword").addEventListener("input", function () {
        showStrength("newStrength", this.value);
    });

    $("passwordForm").addEventListener("submit", function (event) {
        event.preventDefault();
        setError("passwordError", "");

        var user = getCurrentUser();
        if (!user) return forceLogout("Your session has expired. Please log in again.");

        var current = $("currentPassword").value;
        var next = $("newPassword").value;
        var confirm = $("confirmNewPassword").value;

        var problem = passwordProblem(next);
        if (problem) return setError("passwordError", problem);
        if (next !== confirm) return setError("passwordError", "New passwords do not match.");
        if (next === current) return setError("passwordError", "New password must be different from the current one.");

        verifyPassword(user, current).then(function (ok) {
            if (!ok) {
                setError("passwordError", "Current password is incorrect.");
                return;
            }
            return applyPassword(user, next).then(function () {
                saveUsers(getUsers().map(function (u) { return u.email === user.email ? user : u; }));
                $("passwordForm").reset();
                showStrength("newStrength", "");
                showNotification("Password updated successfully.");
            });
        }).catch(function () {
            setError("passwordError", "Could not update the password. Please try again.");
        });
    });

    $("deleteForm").addEventListener("submit", function (event) {
        event.preventDefault();
        setError("deleteError", "");

        var user = getCurrentUser();
        if (!user) return forceLogout("Your session has expired. Please log in again.");

        verifyPassword(user, $("deletePassword").value).then(function (ok) {
            if (!ok) {
                setError("deleteError", "Password is incorrect.");
                return;
            }
            if (!window.confirm("This will permanently delete your account and bookings. Continue?")) return;

            saveUsers(getUsers().filter(function (u) { return u.email !== user.email; }));
            saveBookings(getBookings().filter(function (b) { return b.email !== user.email; }));
            $("deleteForm").reset();
            endSession();
            setLoggedIn(false);
            showAuthPage("login");
            showNotification("Your account has been deleted.");
        });
    });


    /* ===== GLOBAL CLICK HANDLING (no inline handlers, so the CSP can block injected scripts) ===== */

    document.addEventListener("click", function (event) {
        var target = event.target.closest("[data-nav],[data-auth],[data-action],[data-sport],[data-toggle-pw],[data-cancel]");
        if (!target) return;

        if (target.tagName === "A") event.preventDefault();

        if (target.hasAttribute("data-nav")) return showPage(target.getAttribute("data-nav"));
        if (target.hasAttribute("data-auth")) return showAuthPage(target.getAttribute("data-auth"));
        if (target.hasAttribute("data-sport")) return selectSport(target.getAttribute("data-sport"));
        if (target.hasAttribute("data-cancel")) return cancelBooking(target.getAttribute("data-cancel"));

        if (target.getAttribute("data-action") === "logout") return logout();

        if (target.hasAttribute("data-toggle-pw")) {
            var input = $(target.getAttribute("data-toggle-pw"));
            var show = input.type === "password";
            input.type = show ? "text" : "password";
            target.setAttribute("aria-label", show ? "Hide password" : "Show password");
            target.firstElementChild.className = show ? "fa-solid fa-eye-slash" : "fa-solid fa-eye";
        }
    });

    $("menuToggle").addEventListener("click", function () {
        var open = $("mainNav").classList.toggle("open");
        this.setAttribute("aria-expanded", String(open));
    });


    /* ===== INITIAL SETUP ===== */

    document.addEventListener("DOMContentLoaded", function () {

        /* refuse to run inside someone else's frame (clickjacking) */
        if (window.top !== window.self) {
            try { window.top.location = window.self.location; } catch (e) { document.body.textContent = ""; }
            return;
        }

        /* remove the old, insecure session key from the previous version */
        try { localStorage.removeItem("currentUser"); } catch (e) { /* ignore */ }

        setDateLimits();

        if (getCurrentUser()) {
            setLoggedIn(true);
            showPage("dashboard");
        } else {
            setLoggedIn(false);
            showAuthPage("login");
        }

        ["click", "keydown", "touchstart"].forEach(function (name) {
            document.addEventListener(name, function () {
                if (document.body.classList.contains("logged-in")) touchSession();
            }, { passive: true });
        });

        setInterval(function () {
            if (document.body.classList.contains("logged-in") && !getCurrentUser()) {
                forceLogout("You were logged out after 30 minutes of inactivity.");
            }
        }, 30000);
    });

})();