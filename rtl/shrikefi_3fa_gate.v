// ============================================================================
//  shrikefi_3fa_gate.v  (v2)
//  Three-factor authentication gate for Vicharak Shrike-fi
//  (Renesas ForgeFPGA SLG47910 + ESP32-S3)
//
//  Enforced in hardware:
//    Factor 1 - KNOWLEDGE : 6-digit PIN, single wide compare (constant time).
//                           Exponential back-off (2,4,8,16 s) after each
//                           failure and a hard LOCK after MAX_FAILS failures.
//                           Wrong TOTP codes reported by the ESP32 count as
//                           failures too, and the counter only clears after a
//                           FULL 3-factor success, so PIN and TOTP guesses
//                           share one budget.
//    Factor 2 - PRESENCE  : a fresh press of a physical button on an FPGA
//                           GPIO within BTN_WINDOW_MS after a correct PIN.
//    Per-action approval  : inside a session the ESP32 must "arm" a
//                           confirmation, and only a fresh button press then
//                           approves it (each signature / backup / wipe).
//    (Factor 3 - TOTP is verified by the ESP32 while this gate reports AUTH.)
//
//  Link (the 4 config/SPI lines, user IO after configuration):
//      FPGA GPIO3 <- ESP32 GPIO12  SCLK
//      FPGA GPIO4 <- ESP32 GPIO10  SS_n
//      FPGA GPIO5 <- ESP32 GPIO11  MOSI
//      FPGA GPIO6 -> ESP32 GPIO13  MISO
//
//  SPI mode 0, MSB first, 6-byte frames, <= 2 MHz (firmware uses 1 MHz).
//      MOSI : [CMD][ARG2][ARG1][ARG0][CHK][0x00]
//             CHK = 0xA5 ^ CMD ^ ARG2 ^ ARG1 ^ ARG0
//             Frames with a bad length or CHK are ignored.
//      MISO : [STATUS][INFO][SID][TIMER_HI][TIMER_LO][CHK]
//             CHK = 0x5A ^ STATUS ^ INFO ^ SID ^ TIMER_HI ^ TIMER_LO
//             Snapshot taken at SS fall (state BEFORE this frame's command).
//             A floating (0xFF) or stuck-low (0x00) line fails CHK.
//
//      CMD 0x01 VERIFY_PIN   ARG = PIN as 6 BCD digits (123456 -> 0x123456)
//      CMD 0x02 STATUS       no-op
//      CMD 0x03 LOGOUT       end session (ignored when LOCKED)
//      CMD 0x04 PENALIZE     wrong TOTP: end session + count a failure
//      CMD 0x05 SUCCESS      all 3 factors passed: clear failure counter
//      CMD 0x06 ARM_CONFIRM  (AUTH only) wait CONFIRM_MS for a button press
//      CMD 0x07 CONSUME      clear confirm flag / disarm
//      CMD 0x08 TOUCH        arm a presence-only confirmation (also while IDLE)
//
//      STATUS[7] = 1 (alive)       STATUS[6:4] = failure count
//      STATUS[3] = LOCKED          STATUS[2]   = button pressed now
//      STATUS[1] = AUTH            STATUS[0]   = WAITING for button
//      INFO[7]   = back-off active INFO[6:5]   = raw state
//      INFO[4]   = confirm OK      INFO[3]     = confirm armed
//      INFO[2:0] = 3'b101 magic
//      SID       = session id, +1 every time a session starts (binds the
//                  ESP32's unlocked state to exactly one FPGA session)
//      TIMER     = ms left in the button window / session
//
//  LED (GPIO16): off = idle, 4 Hz blink = press button to log in,
//                solid = session, 8 Hz blink = press button to APPROVE,
//                1 Hz blink = LOCKED (power-cycle to clear).
// ============================================================================

(* top *) module shrikefi_3fa_gate (
    (* iopad_external_pin, clkbuf_inhibit *) input  clk,         // OSC_CLK (50 MHz)
    (* iopad_external_pin *)                 output clk_en,      // OSC_EN

    (* iopad_external_pin *)                 input  spi_sclk,    // GPIO3_IN
    (* iopad_external_pin *)                 input  spi_ss_n,    // GPIO4_IN
    (* iopad_external_pin *)                 input  spi_mosi,    // GPIO5_IN
    (* iopad_external_pin *)                 output spi_miso,    // GPIO6_OUT
    (* iopad_external_pin *)                 output spi_miso_oe, // GPIO6_OE

    (* iopad_external_pin *)                 input  btn_n,       // free header GPIO _IN, active low
    (* iopad_external_pin *)                 output led,         // GPIO16_OUT
    (* iopad_external_pin *)                 output led_en       // GPIO16_OE
);

    // ------------------------------------------------------------------------
    //  Configuration  (CHANGE PIN_BCD before you build!)
    // ------------------------------------------------------------------------
    parameter [23:0] PIN_BCD        = 24'h123456;   // your 6-digit PIN
    parameter        CLK_HZ         = 50_000_000;
    parameter [2:0]  MAX_FAILS      = 3'd5;         // failures before LOCK
    parameter [15:0] BTN_WINDOW_MS  = 16'd10_000;   // 10 s to press button
    parameter [15:0] SESSION_MS     = 16'd60_000;   // 60 s session
    parameter [15:0] BACKOFF_MS     = 16'd2_000;    // base back-off, doubles per failure
    parameter [13:0] CONFIRM_MS     = 14'd15_000;   // 15 s to approve an action
    parameter [4:0]  DEBOUNCE_MS    = 5'd20;

    localparam [15:0] MS_DIV = CLK_HZ / 1000 - 1;

    localparam [1:0] S_IDLE     = 2'd0,
                     S_WAIT_BTN = 2'd1,
                     S_AUTH     = 2'd2,
                     S_LOCKED   = 2'd3;

    localparam [7:0] CMD_VERIFY   = 8'h01,
                     CMD_STATUS   = 8'h02,
                     CMD_LOGOUT   = 8'h03,
                     CMD_PENALIZE = 8'h04,
                     CMD_SUCCESS  = 8'h05,
                     CMD_ARM      = 8'h06,
                     CMD_CONSUME  = 8'h07,
                     CMD_TOUCH    = 8'h08;   // presence only (FIDO2 "user present"); unlocks nothing

    assign clk_en = 1'b1;     // keep on-chip oscillator running
    assign led_en = 1'b1;     // LED pin is always an output

    // ------------------------------------------------------------------------
    //  1 ms tick + free-running ms counter for LED blink
    // ------------------------------------------------------------------------
    reg [15:0] div_cnt = 16'd0;
    reg        tick    = 1'b0;
    reg [9:0]  blink   = 10'd0;

    always @(posedge clk) begin
        if (div_cnt == MS_DIV) begin
            div_cnt <= 16'd0;
            tick    <= 1'b1;
            blink   <= blink + 10'd1;
        end else begin
            div_cnt <= div_cnt + 16'd1;
            tick    <= 1'b0;
        end
    end

    // ------------------------------------------------------------------------
    //  Button: synchronise, debounce, detect a fresh press edge
    // ------------------------------------------------------------------------
    reg [1:0] btn_sync = 2'b00;          // active-high "pressed"
    reg       btn_db   = 1'b0;
    reg       btn_db_q = 1'b0;
    reg [4:0] db_cnt   = 5'd0;

    always @(posedge clk) begin
        btn_sync <= {btn_sync[0], ~btn_n};
        btn_db_q <= btn_db;
        if (tick) begin
            if (btn_sync[1] == btn_db) begin
                db_cnt <= 5'd0;
            end else if (db_cnt == DEBOUNCE_MS - 5'd1) begin
                db_cnt <= 5'd0;
                btn_db <= btn_sync[1];
            end else begin
                db_cnt <= db_cnt + 5'd1;
            end
        end
    end

    wire btn_press = btn_db & ~btn_db_q;   // released -> pressed

    // ------------------------------------------------------------------------
    //  FSM registers (declared first so the SPI block can snapshot them)
    // ------------------------------------------------------------------------
    reg [1:0]  state         = S_IDLE;
    reg [2:0]  fails         = 3'd0;
    reg [15:0] timer_ms      = 16'd0;
    reg [15:0] backoff_ms    = 16'd0;
    reg [13:0] confirm_ms    = 14'd0;
    reg        confirm_armed = 1'b0;
    reg        confirm_ok    = 1'b0;
    reg        touch_mode    = 1'b0;   // confirmation armed by CMD_TOUCH while IDLE
    reg [7:0]  session_id    = 8'd0;

    wire backoff_active = (backoff_ms != 16'd0);
    wire [15:0] backoff_next = BACKOFF_MS << fails;     // 2,4,8,16,32 s

    wire [7:0] status_byte = {1'b1, fails, (state == S_LOCKED), btn_db,
                              (state == S_AUTH), (state == S_WAIT_BTN)};
    wire [7:0] info_byte   = {backoff_active, state, confirm_ok, confirm_armed, 3'b101};
    wire [7:0] tx_chk      = 8'h5A ^ status_byte ^ info_byte ^ session_id
                                   ^ timer_ms[15:8] ^ timer_ms[7:0];

    // ------------------------------------------------------------------------
    //  SPI slave (mode 0), oversampled by the 50 MHz clock
    // ------------------------------------------------------------------------
    reg [2:0] sclk_r = 3'b000;
    reg [2:0] ss_r   = 3'b111;
    reg [1:0] mosi_r = 2'b00;

    always @(posedge clk) begin
        sclk_r <= {sclk_r[1:0], spi_sclk};
        ss_r   <= {ss_r[1:0],   spi_ss_n};
        mosi_r <= {mosi_r[0],   spi_mosi};
    end

    wire sclk_rise = (sclk_r[2:1] == 2'b01);
    wire sclk_fall = (sclk_r[2:1] == 2'b10);
    wire ss_fall   = (ss_r[2:1]   == 2'b10);
    wire ss_rise   = (ss_r[2:1]   == 2'b01);
    wire ss_active = ~ss_r[1];

    reg [47:0] rx_sr     = 48'd0;
    reg [47:0] tx_sr     = 48'd0;
    reg [5:0]  bit_cnt   = 6'd0;
    reg        cmd_valid = 1'b0;
    reg [7:0]  cmd_op    = 8'd0;
    reg [23:0] cmd_arg   = 24'd0;

    wire [7:0] rx_chk_calc = 8'hA5 ^ rx_sr[47:40] ^ rx_sr[39:32]
                                   ^ rx_sr[31:24] ^ rx_sr[23:16];
    wire       rx_frame_ok = (bit_cnt == 6'd48) && (rx_sr[15:8] == rx_chk_calc);

    always @(posedge clk) begin
        cmd_valid <= 1'b0;
        if (cmd_valid) begin          // FSM consumed it this cycle: scrub
            cmd_op  <= 8'd0;
            cmd_arg <= 24'd0;
        end

        if (ss_fall) begin
            bit_cnt <= 6'd0;
            rx_sr   <= 48'd0;
            tx_sr   <= {status_byte, info_byte, session_id, timer_ms, tx_chk};
        end else if (ss_active) begin
            if (sclk_rise) begin
                rx_sr <= {rx_sr[46:0], mosi_r[1]};
                if (bit_cnt != 6'd63) bit_cnt <= bit_cnt + 6'd1;
            end
            if (sclk_fall)
                tx_sr <= {tx_sr[46:0], 1'b0};
        end

        if (ss_rise) begin
            if (rx_frame_ok) begin
                cmd_valid <= 1'b1;
                cmd_op    <= rx_sr[47:40];
                cmd_arg   <= rx_sr[39:16];
            end
            rx_sr <= 48'd0;           // don't leave the PIN in the shift register
        end
    end

    assign spi_miso    = tx_sr[47];
    assign spi_miso_oe = ss_active;     // only drive while selected

    // ------------------------------------------------------------------------
    //  Authentication FSM
    //  (later assignments in this block take priority over earlier ones)
    // ------------------------------------------------------------------------
    wire pin_match = (cmd_arg == PIN_BCD);   // single wide compare: constant time

    always @(posedge clk) begin
        // confirmation exists inside a session, or as a presence-only touch while idle
        if (state != S_AUTH && !(state == S_IDLE && touch_mode)) begin
            confirm_armed <= 1'b0;
            confirm_ok    <= 1'b0;
            confirm_ms    <= 14'd0;
            touch_mode    <= 1'b0;
        end

        // timers
        if (tick && backoff_active)
            backoff_ms <= backoff_ms - 16'd1;

        if (tick && confirm_ms != 14'd0) begin
            confirm_ms <= confirm_ms - 14'd1;
            if (confirm_ms == 14'd1) begin
                confirm_armed <= 1'b0;           // approval window expired
                touch_mode    <= 1'b0;
            end
        end

        if (tick && timer_ms != 16'd0) begin
            timer_ms <= timer_ms - 16'd1;
            if (timer_ms == 16'd1 && (state == S_WAIT_BTN || state == S_AUTH))
                state <= S_IDLE;                 // window / session expired
        end

        // factor 2: physical button press while waiting
        if (state == S_WAIT_BTN && btn_press) begin
            state      <= S_AUTH;
            timer_ms   <= SESSION_MS;
            session_id <= session_id + 8'd1;
        end

        // per-action approval: fresh press while armed
        if ((state == S_AUTH || (state == S_IDLE && touch_mode)) &&
            btn_press && confirm_armed && confirm_ms != 14'd0) begin
            confirm_ok    <= 1'b1;
            confirm_armed <= 1'b0;
            confirm_ms    <= 14'd0;
        end

        // commands from the ESP32
        if (cmd_valid) begin
            case (cmd_op)
                CMD_VERIFY: begin
                    if (state == S_IDLE && !backoff_active) begin
                        if (pin_match) begin
                            state    <= S_WAIT_BTN;
                            timer_ms <= BTN_WINDOW_MS;
                            // fails NOT cleared here: only a full 3FA success clears it
                        end else begin
                            fails      <= fails + 3'd1;
                            backoff_ms <= backoff_next;
                            if (fails >= MAX_FAILS - 3'd1)
                                state <= S_LOCKED;   // stays locked until reconfig
                        end
                    end
                end
                CMD_PENALIZE: begin
                    if (state == S_AUTH) begin
                        state      <= S_IDLE;
                        timer_ms   <= 16'd0;
                        fails      <= fails + 3'd1;
                        backoff_ms <= backoff_next;
                        if (fails >= MAX_FAILS - 3'd1)
                            state <= S_LOCKED;
                    end
                end
                CMD_SUCCESS: begin
                    if (state == S_AUTH)
                        fails <= 3'd0;
                end
                CMD_ARM: begin
                    if (state == S_AUTH) begin
                        confirm_armed <= 1'b1;
                        confirm_ok    <= 1'b0;
                        confirm_ms    <= CONFIRM_MS;
                    end
                end
                CMD_CONSUME: begin
                    confirm_armed <= 1'b0;
                    confirm_ok    <= 1'b0;
                    confirm_ms    <= 14'd0;
                    touch_mode    <= 1'b0;
                end
                CMD_TOUCH: begin                 // proves presence only; no PIN, no session
                    if (state == S_IDLE || state == S_AUTH) begin
                        confirm_armed <= 1'b1;
                        confirm_ok    <= 1'b0;
                        confirm_ms    <= CONFIRM_MS;
                        touch_mode    <= (state == S_IDLE);
                    end
                end
                CMD_LOGOUT: begin
                    if (state != S_LOCKED) begin
                        state    <= S_IDLE;
                        timer_ms <= 16'd0;
                    end
                end
                default: ;   // CMD_STATUS and unknown: no action
            endcase
        end
    end

    // ------------------------------------------------------------------------
    //  LED
    // ------------------------------------------------------------------------
    reg led_r = 1'b0;
    always @(posedge clk) begin
        case (state)
            S_IDLE:     led_r <= confirm_armed ? blink[6] : 1'b0;      // ~8 Hz = touch to confirm
            S_WAIT_BTN: led_r <= blink[7];                          // ~4 Hz
            S_AUTH:     led_r <= confirm_armed ? blink[6] : 1'b1;   // ~8 Hz = approve
            S_LOCKED:   led_r <= blink[9];                          // ~1 Hz
        endcase
    end
    assign led = led_r;

endmodule
