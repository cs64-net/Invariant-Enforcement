/**
 * terminal.js — Client-side terminal module for SSH Web Terminal.
 *
 * Manages xterm.js lifecycle, SocketIO connection to /terminal namespace,
 * clipboard support, resize handling, and connection status.
 *
 * Requirements: 3.3, 5.1, 6.1, 6.2, 6.3, 6.4, 6.5, 6.6, 6.7, 7.5, 10.3, 12.4
 */
(function (global) {
    'use strict';

    var term = null;
    var fitAddon = null;
    var socket = null;
    var currentSessionId = null;
    var currentFwId = null;
    var currentCsrfToken = null;
    var currentSessionMode = null;
    var _resizeTimeout = null;

    /**
     * Initialize xterm.js terminal with dark theme, monospace font, 1000-line scrollback.
     * Req 6.1, 6.6
     */
    function initTerminal(containerId, fwId, sessionMode, sessionId) {
        currentFwId = fwId;
        currentSessionMode = sessionMode;
        currentSessionId = sessionId || null;

        var container = document.getElementById(containerId);
        if (!container) {
            console.error('Terminal container not found:', containerId);
            return null;
        }

        // Dispose previous terminal if any
        if (term) {
            term.dispose();
            term = null;
        }

        // Create xterm.js instance — dark theme, monospace font, 1000-line scrollback (Req 6.1, 6.6)
        term = new Terminal({
            theme: {
                background: '#0d1117',
                foreground: '#c9d1d9',
                cursor: '#58a6ff',
                cursorAccent: '#0d1117',
                selectionBackground: 'rgba(56, 139, 253, 0.3)',
                black: '#484f58',
                red: '#ff7b72',
                green: '#3fb950',
                yellow: '#d29922',
                blue: '#58a6ff',
                magenta: '#bc8cff',
                cyan: '#39c5cf',
                white: '#b1bac4',
                brightBlack: '#6e7681',
                brightRed: '#ffa198',
                brightGreen: '#56d364',
                brightYellow: '#e3b341',
                brightBlue: '#79c0ff',
                brightMagenta: '#d2a8ff',
                brightCyan: '#56d4dd',
                brightWhite: '#f0f6fc'
            },
            fontFamily: "'JetBrains Mono', 'Fira Code', 'SF Mono', 'Cascadia Code', 'Consolas', monospace",
            fontSize: 14,
            scrollback: 1000,
            cursorBlink: true,
            cursorStyle: 'block',
            allowProposedApi: true
        });

        // Attach fit addon for auto-resize (Req 6.4)
        fitAddon = new FitAddon.FitAddon();
        term.loadAddon(fitAddon);

        // Open terminal in container — all output rendered via xterm.js (Req 12.4)
        term.open(container);

        // Initial fit
        try {
            fitAddon.fit();
        } catch (e) {
            // Container may not be visible yet
        }

        // Wire keyboard input to SocketIO (Req 5.1)
        term.onData(function (data) {
            if (socket && socket.connected) {
                socket.emit('input', { data: btoa(data) });
            }
        });

        // Clipboard support (Req 6.2, 6.3)
        _setupClipboard();

        // Resize handling (Req 6.5)
        _setupResize();

        return term;
    }

    /**
     * Connect to SocketIO /terminal namespace with auth payload including CSRF token.
     * Req 5.1, 10.3
     */
    function connectWebSocket(fwId, csrfToken, sessionMode, sessionId) {
        currentFwId = fwId;
        currentCsrfToken = csrfToken;
        currentSessionMode = sessionMode;

        // Disconnect existing socket if any
        if (socket) {
            socket.disconnect();
            socket = null;
        }

        showStatus('connecting');

        // Build auth payload with CSRF token (Req 10.3)
        var auth = {
            csrf_token: csrfToken,
            fw_id: fwId,
            session_mode: sessionMode || 'new'
        };
        if (sessionId) {
            auth.session_id = sessionId;
        }

        socket = io('/terminal', {
            auth: auth,
            transports: ['websocket', 'polling'],
            reconnection: false
        });

        // --- Server event handlers ---

        // connected: session established (Req 5.1)
        socket.on('connected', function (data) {
            currentSessionId = data.session_id;
            showStatus('connected');
            if (term) {
                term.focus();
                // Send initial size
                _emitResize();
            }
        });

        // output: SSH output as base64 — decode and write to xterm (Req 12.4)
        socket.on('output', function (data) {
            if (term && data && data.data) {
                try {
                    var decoded = atob(data.data);
                    term.write(decoded);
                } catch (e) {
                    console.error('Failed to decode terminal output:', e);
                }
            }
        });

        // error: display error in terminal
        socket.on('error', function (data) {
            if (term && data && data.message) {
                term.write('\r\n\x1b[1;31mError: ' + data.message + '\x1b[0m\r\n');
            }
            showStatus('disconnected');
        });

        // session_expired: auth session expired (Req 8.3)
        socket.on('session_expired', function (data) {
            showStatus('disconnected');
            if (term) {
                term.write('\r\n\x1b[1;33mSession expired. Redirecting to login...\x1b[0m\r\n');
            }
            if (data && data.login_url) {
                setTimeout(function () {
                    window.location.href = data.login_url;
                }, 2000);
            }
        });

        // info: informational messages
        socket.on('info', function (data) {
            if (term && data && data.message) {
                term.write('\r\n\x1b[1;36m' + data.message + '\x1b[0m\r\n');
            }
        });

        // Unexpected disconnect — show "Connection Lost" with Reconnect button (Req 7.5)
        socket.on('disconnect', function (reason) {
            showStatus('disconnected');
            if (reason !== 'io client disconnect') {
                _showReconnectOverlay();
            }
        });

        socket.on('connect_error', function (err) {
            showStatus('disconnected');
            if (term) {
                term.write('\r\n\x1b[1;31mConnection failed: ' + (err.message || 'Unknown error') + '\x1b[0m\r\n');
            }
        });

        return socket;
    }

    /**
     * Handle terminal resize — fit addon + emit resize event.
     * Req 6.4, 6.5
     */
    function handleResize() {
        if (!term || !fitAddon) return;
        try {
            fitAddon.fit();
            _emitResize();
        } catch (e) {
            // Ignore fit errors when container is hidden
        }
    }

    /**
     * Copy selected text to clipboard.
     * Req 6.2
     */
    function handleCopy() {
        if (!term) return false;
        var selection = term.getSelection();
        if (selection) {
            navigator.clipboard.writeText(selection).catch(function () {
                // Fallback: use deprecated execCommand
                _fallbackCopy(selection);
            });
            return true;
        }
        return false;
    }

    /**
     * Paste from clipboard into terminal.
     * Req 6.3
     */
    function handlePaste() {
        if (!term || !socket || !socket.connected) return;
        navigator.clipboard.readText().then(function (text) {
            if (text) {
                socket.emit('input', { data: btoa(text) });
            }
        }).catch(function () {
            // Clipboard API may not be available
        });
    }

    /**
     * Update connection status indicator.
     * Req 6.7
     */
    function showStatus(state) {
        var indicator = document.getElementById('terminalStatusIndicator');
        var text = document.getElementById('terminalStatusText');
        if (!indicator || !text) return;

        indicator.className = 'terminal-status terminal-status-' + state;
        var labels = {
            connecting: 'Connecting',
            connected: 'Connected',
            disconnected: 'Disconnected'
        };
        text.textContent = labels[state] || 'Disconnected';
    }

    /**
     * Disconnect and clean up the terminal.
     */
    function destroy() {
        if (socket) {
            socket.disconnect();
            socket = null;
        }
        if (term) {
            term.dispose();
            term = null;
        }
        fitAddon = null;
        currentSessionId = null;
    }

    /**
     * Get the current session ID.
     */
    function getSessionId() {
        return currentSessionId;
    }

    // --- Private helpers ---

    /**
     * Set up clipboard support via keyboard shortcuts and right-click.
     * Ctrl+C copies when text is selected, otherwise sends SIGINT.
     * Ctrl+V pastes. Right-click context menu for copy/paste.
     * Req 6.2, 6.3
     */
    function _setupClipboard() {
        if (!term) return;

        // Ctrl+C: copy if selection exists, otherwise let it pass through as SIGINT
        term.attachCustomKeyEventHandler(function (ev) {
            // Ctrl+C with selection → copy
            if (ev.ctrlKey && ev.key === 'c' && ev.type === 'keydown') {
                if (term.hasSelection()) {
                    handleCopy();
                    term.clearSelection();
                    return false; // Prevent default (don't send ^C)
                }
                // No selection — let xterm handle it (sends ^C to shell)
                return true;
            }
            // Ctrl+V → paste
            if (ev.ctrlKey && ev.key === 'v' && ev.type === 'keydown') {
                handlePaste();
                return false;
            }
            return true;
        });

        // Right-click context menu: paste if no selection, copy if selection
        if (term.element) {
            term.element.addEventListener('contextmenu', function (ev) {
                ev.preventDefault();
                if (term.hasSelection()) {
                    handleCopy();
                    term.clearSelection();
                } else {
                    handlePaste();
                }
            });
        }
    }

    /**
     * Set up window/panel resize listener.
     * Req 6.4, 6.5
     */
    function _setupResize() {
        window.addEventListener('resize', function () {
            // Debounce resize events
            if (_resizeTimeout) clearTimeout(_resizeTimeout);
            _resizeTimeout = setTimeout(function () {
                handleResize();
            }, 150);
        });
    }

    /**
     * Emit current terminal dimensions to server.
     */
    function _emitResize() {
        if (!term || !socket || !socket.connected) return;
        socket.emit('resize', {
            rows: term.rows,
            cols: term.cols
        });
    }

    /**
     * Show "Connection Lost" overlay with Reconnect button.
     * Req 7.5
     */
    function _showReconnectOverlay() {
        if (!term) return;

        term.write('\r\n\x1b[1;31m── Connection Lost ──\x1b[0m\r\n');

        // Create reconnect button overlay
        var container = term.element ? term.element.parentElement : null;
        if (!container) return;

        // Remove existing overlay if any
        var existing = container.querySelector('.terminal-reconnect-overlay');
        if (existing) existing.remove();

        var overlay = document.createElement('div');
        overlay.className = 'terminal-reconnect-overlay';
        overlay.style.cssText = 'position:absolute;bottom:1rem;left:50%;transform:translateX(-50%);z-index:10;';

        var btn = document.createElement('button');
        btn.textContent = 'Reconnect';
        btn.style.cssText = 'padding:0.4rem 1.2rem;background:#58a6ff;color:#fff;border:none;border-radius:4px;cursor:pointer;font-size:0.875rem;';
        btn.addEventListener('click', function () {
            overlay.remove();
            if (currentFwId && currentCsrfToken) {
                connectWebSocket(currentFwId, currentCsrfToken, currentSessionMode, currentSessionId);
            }
        });

        overlay.appendChild(btn);
        container.style.position = 'relative';
        container.appendChild(overlay);
    }

    /**
     * Fallback copy using execCommand for older browsers.
     */
    function _fallbackCopy(text) {
        var textarea = document.createElement('textarea');
        textarea.value = text;
        textarea.style.cssText = 'position:fixed;left:-9999px;';
        document.body.appendChild(textarea);
        textarea.select();
        try {
            document.execCommand('copy');
        } catch (e) {
            // Ignore
        }
        document.body.removeChild(textarea);
    }

    /**
     * Clean up on page unload.
     * For "new" sessions: disconnect so the server destroys the SSH session.
     * For "existing" sessions: let the session persist (keep_alive=true on server).
     */
    function _setupBeforeUnload() {
        window.addEventListener('beforeunload', function () {
            if (socket && socket.connected) {
                socket.disconnect();
            }
        });
    }

    // Wire up beforeunload immediately
    _setupBeforeUnload();

    /**
     * Get the current session mode.
     */
    function getSessionMode() {
        return currentSessionMode;
    }

    // --- Public API ---
    global.TerminalModule = {
        initTerminal: initTerminal,
        connectWebSocket: connectWebSocket,
        handleResize: handleResize,
        handleCopy: handleCopy,
        handlePaste: handlePaste,
        showStatus: showStatus,
        destroy: destroy,
        getSessionId: getSessionId,
        getSessionMode: getSessionMode
    };

    // --- Auto-initialize when TERMINAL_CONFIG is available (for terminal.html page) ---
    if (typeof global.TERMINAL_CONFIG !== 'undefined') {
        var cfg = global.TERMINAL_CONFIG;
        document.addEventListener('DOMContentLoaded', function () {
            initTerminal(cfg.containerId, cfg.fwId, cfg.sessionMode, cfg.sessionId);
            connectWebSocket(cfg.fwId, cfg.csrfToken, cfg.sessionMode, cfg.sessionId);
        });
    }

})(window);
