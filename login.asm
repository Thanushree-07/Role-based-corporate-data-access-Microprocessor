;============================================================
; MCMP - Role-Based Secure Corporate Data Access Controller
; 8086 Assembly Core Engine - ALL LOGIC HERE
;
; FILES USED:
;   input.txt    - Python writes: line1=action, line2=role,
;                  line3=password, line4=name (for EMPLOYEE login)
;                  line5=emp_id, line6=old_sal, line7=new_sal
;   users.txt    - Python writes from DB:
;                  FORMAT: NAME|PASSWORD\r\n (one per employee)
;                  e.g.  AARAV SHARMA|emp123
;   result.txt   - Assembly writes result back to Python
;   attempts.txt - Assembly tracks failed login attempts
;   audit.log    - Assembly appends salary change entries
;
; ACTIONS:
;   LOGIN  -> OK_HR / OK_EMPLOYEE / FAIL / LOCKED
;   UPDATE -> SAL_OK / SAL_FAIL
;============================================================

.model small
.stack 400h

.data
    ; -- File names ------------------------------------------
    f_input     db "input.txt",   0
    f_result    db "result.txt",  0
    f_attempts  db "attempts.txt",0
    f_audit     db "audit.log",   0
    f_users     db "users.txt",   0

    ; -- HR master password ----------------------------------
    master_pw   db "Thanu@07"
    pw_len      equ 8

    ; -- Max attempts before lock ----------------------------
    max_att     db 3

    ; -- Input buffers ----------------------------------------
    buf_action  db 10 dup(0)    ; LOGIN or UPDATE
    buf_role    db 12 dup(0)    ; HR or EMPLOYEE
    buf_pw      db 20 dup(0)    ; password entered
    buf_name    db 40 dup(0)    ; employee name (for EMPLOYEE login)
    buf_empid   db 6  dup(0)    ; employee id
    buf_newsal  db 10 dup(0)    ; new salary string
    buf_oldsal  db 10 dup(0)    ; old salary string
    file_buf    db 200 dup(0)   ; input.txt read buffer (7 lines, needs ~150 bytes)

    ; -- users.txt buffer (holds entire file) ----------------
    users_buf   db 2000 dup(0)  ; up to 2000 bytes for all users

    ; -- Result messages --------------------------------------
    msg_ok_hr   db "OK_HR",      0
    msg_ok_emp  db "OK_EMPLOYEE",0
    msg_fail    db "FAIL",       0
    msg_locked  db "LOCKED",     0
    msg_sal_ok  db "SAL_OK",     0
    msg_sal_fail db "SAL_FAIL",  0

    ; -- Attempt counter buffer -------------------------------
    att_buf     db 2 dup(0)
    att_count   db 0

    ; -- Salary math -----------------------------------------
    old_sal_num dw 0
    new_sal_num dw 0
    cap_sal_num dw 0

    ; -- Audit helpers ----------------------------------------
    crlf        db 0Dh, 0Ah
    audit_line  db "SALARY_UPDATED|", 0
    pipe        db "|", 0

.code
main proc
    mov  ax, @data
    mov  ds, ax

    ;----------------------------------------------------------
    ; STEP 1: Read input.txt
    ;----------------------------------------------------------
    mov  ah, 3Dh
    mov  al, 0
    mov  dx, offset f_input
    int  21h
    jc   write_fail
    mov  bx, ax

    mov  ah, 3Fh
    mov  cx, 199
    mov  dx, offset file_buf
    int  21h

    mov  ah, 3Eh
    int  21h

    ;----------------------------------------------------------
    ; STEP 2: Parse input.txt lines
    ; line1=action  line2=role   line3=password
    ; line4=name    line5=empid  line6=oldsal  line7=newsal
    ;----------------------------------------------------------
    mov  si, offset file_buf

    mov  di, offset buf_action
    call parse_line

    mov  di, offset buf_role
    call parse_line

    mov  di, offset buf_pw
    call parse_line

    mov  di, offset buf_name
    call parse_line

    mov  di, offset buf_empid
    call parse_line

    mov  di, offset buf_oldsal
    call parse_line

    mov  di, offset buf_newsal
    call parse_line

    ;----------------------------------------------------------
    ; STEP 3: Route by action
    ;----------------------------------------------------------
    mov  al, buf_action[0]
    cmp  al, 'L'
    je   do_login
    cmp  al, 'U'
    je   do_update
    jmp  write_fail

;------------------------------------------------------------
; LOGIN FLOW
;------------------------------------------------------------
do_login:
    ; Check lock
    call read_attempts
    cmp  al, max_att
    jge  write_locked

    ; Branch by role
    mov  al, buf_role[0]
    cmp  al, 'H'
    je   do_hr_login
    cmp  al, 'E'
    je   do_emp_login
    jmp  write_fail

;------------------------------------------------------------
; HR LOGIN — compare against master password (unchanged)
;------------------------------------------------------------
do_hr_login:
    mov  si, offset buf_pw
    mov  di, offset master_pw
    mov  cx, pw_len

hr_pw_check:
    mov  al, [si]
    mov  bl, [di]
    cmp  al, bl
    jne  pw_wrong
    inc  si
    inc  di
    loop hr_pw_check

    ; Ensure no extra chars
    cmp  byte ptr [si], 0
    jne  pw_wrong

    call reset_attempts
    jmp  write_ok_hr

;------------------------------------------------------------
; EMPLOYEE LOGIN — search users.txt for NAME|PASSWORD match
;------------------------------------------------------------
do_emp_login:
    ; Read users.txt into users_buf
    mov  ah, 3Dh
    mov  al, 0
    mov  dx, offset f_users
    int  21h
    jc   pw_wrong          ; if users.txt missing -> fail

    mov  bx, ax
    mov  ah, 3Fh
    mov  cx, 1999
    mov  dx, offset users_buf
    int  21h
    push ax                ; save bytes read
    mov  ah, 3Eh
    int  21h
    pop  ax
    ; null-terminate
    mov  si, offset users_buf
    add  si, ax
    mov  byte ptr [si], 0

    ; Now scan users_buf line by line
    ; Each line: NAME|PASSWORD\r\n
    mov  si, offset users_buf

scan_users:
    ; Check end of buffer
    cmp  byte ptr [si], 0
    je   pw_wrong

    ; Try to match buf_name against current line's NAME part
    ; (compare up to '|')
    push si
    mov  di, offset buf_name
    call match_name        ; returns ZF=1 if match
    pop  si
    je   name_matched

    ; No match — skip to next line
    call skip_line
    jmp  scan_users

name_matched:
    ; Name matched — now skip to '|' and compare password
    ; Advance SI past the name to '|'
find_pipe:
    mov  al, [si]
    cmp  al, '|'
    je   at_pipe
    cmp  al, 0
    je   pw_wrong
    inc  si
    jmp  find_pipe

at_pipe:
    inc  si                ; skip '|' itself

    ; Compare buf_pw against password in this line (until CR/LF/null)
    mov  di, offset buf_pw
emp_pw_check:
    mov  al, [si]          ; char from users.txt
    mov  bl, [di]          ; char from entered password
    ; Both ended at same time = match
    cmp  al, 0Dh
    je   check_pw_end
    cmp  al, 0Ah
    je   check_pw_end
    cmp  al, 0
    je   check_pw_end
    ; File char is real — compare
    cmp  al, bl
    jne  pw_wrong
    inc  si
    inc  di
    jmp  emp_pw_check

check_pw_end:
    ; File password ended — entered password must also end
    cmp  byte ptr [di], 0
    jne  pw_wrong

    ; Match!
    call reset_attempts
    jmp  write_ok_emp

pw_wrong:
    call read_attempts
    inc  al
    call write_attempts
    cmp  al, max_att
    jge  write_locked
    jmp  write_fail

;------------------------------------------------------------
; UPDATE SALARY FLOW
;------------------------------------------------------------
do_update:
    mov  si, offset buf_oldsal
    call str_to_word
    mov  old_sal_num, ax

    mov  si, offset buf_newsal
    call str_to_word
    mov  new_sal_num, ax

    mov  ax, old_sal_num
    mov  bx, 120
    mul  bx
    mov  bx, 100
    div  bx
    mov  cap_sal_num, ax

    mov  ax, new_sal_num
    cmp  ax, cap_sal_num
    jg   salary_exceeds

    call write_audit
    mov  si, offset msg_sal_ok
    call write_result
    jmp  done

salary_exceeds:
    mov  si, offset msg_sal_fail
    call write_result
    jmp  done

;------------------------------------------------------------
; RESULT WRITERS
;------------------------------------------------------------
write_ok_hr:
    mov  si, offset msg_ok_hr
    call write_result
    jmp  done

write_ok_emp:
    mov  si, offset msg_ok_emp
    call write_result
    jmp  done

write_locked:
    mov  si, offset msg_locked
    call write_result
    jmp  done

write_fail:
    mov  si, offset msg_fail
    call write_result

done:
    mov  ah, 4Ch
    int  21h
main endp


;------------------------------------------------------------
; PROC: match_name
; SI = pointer into users_buf at start of a line
; DI = pointer to buf_name (null-terminated, uppercase)
; Returns: ZF=1 if name matches up to '|', ZF=0 otherwise
;------------------------------------------------------------
match_name proc
    push si
    push di
mn_loop:
    mov  al, [si]
    mov  bl, [di]
    ; End of buf_name
    cmp  bl, 0
    jne  mn_cmp
    ; buf_name ended — file must show '|' here
    cmp  al, '|'
    je   mn_match
    jmp  mn_nomatch
mn_cmp:
    cmp  al, bl
    jne  mn_nomatch
    inc  si
    inc  di
    jmp  mn_loop
mn_match:
    pop  di
    pop  si
    ; set ZF=1 by comparing equal values
    xor  ax, ax
    cmp  ax, 0
    ret
mn_nomatch:
    pop  di
    pop  si
    ; set ZF=0
    xor  ax, ax
    cmp  ax, 1
    ret
match_name endp


;------------------------------------------------------------
; PROC: skip_line
; Advances SI past current line (past CR/LF)
;------------------------------------------------------------
skip_line proc
sl_loop:
    mov  al, [si]
    cmp  al, 0
    je   sl_done
    inc  si
    cmp  al, 0Ah
    jne  sl_loop
sl_done:
    ret
skip_line endp


;------------------------------------------------------------
; PROC: parse_line
; Reads from [SI] into [DI] until CR, LF, or null
; Advances SI past all CR/LF bytes
;------------------------------------------------------------
parse_line proc
    push cx
    mov  cx, 0
pl_loop:
    mov  al, [si]
    cmp  al, 0Dh
    je   pl_skip_eol
    cmp  al, 0Ah
    je   pl_skip_eol
    cmp  al, 00h
    je   pl_done
    mov  [di], al
    inc  si
    inc  di
    inc  cx
    cmp  cx, 39
    jl   pl_loop
    jmp  pl_done
pl_skip_eol:
    inc  si
    mov  al, [si]
    cmp  al, 0Dh
    je   pl_skip_eol
    cmp  al, 0Ah
    je   pl_skip_eol
pl_done:
    mov  byte ptr [di], 0
    pop  cx
    ret
parse_line endp


;------------------------------------------------------------
; PROC: write_result
;------------------------------------------------------------
write_result proc
    push ax
    push bx
    push cx
    push dx
    push si

    mov  cx, 0
wr_len:
    mov  al, [si]
    cmp  al, 0
    je   wr_len_done
    inc  cx
    inc  si
    jmp  wr_len
wr_len_done:
    pop  si

    mov  ah, 3Ch
    mov  cx, 0
    mov  dx, offset f_result
    int  21h
    jc   wr_end
    mov  bx, ax

    push si
    mov  cx, 0
wr_len2:
    mov  al, [si]
    cmp  al, 0
    je   wr_len2_done
    inc  cx
    inc  si
    jmp  wr_len2
wr_len2_done:
    pop  si

    mov  ah, 40h
    mov  dx, si
    int  21h
    mov  ah, 3Eh
    int  21h
wr_end:
    pop  dx
    pop  cx
    pop  bx
    pop  ax
    ret
write_result endp


;------------------------------------------------------------
; PROC: read_attempts
;------------------------------------------------------------
read_attempts proc
    push bx
    push cx
    push dx

    mov  ah, 3Dh
    mov  al, 0
    mov  dx, offset f_attempts
    int  21h
    jc   ra_none

    mov  bx, ax
    mov  ah, 3Fh
    mov  cx, 1
    mov  dx, offset att_buf
    int  21h
    mov  ah, 3Eh
    int  21h

    mov  al, att_buf[0]
    sub  al, '0'
    jmp  ra_done

ra_none:
    mov  al, 0

ra_done:
    mov  att_count, al
    pop  dx
    pop  cx
    pop  bx
    ret
read_attempts endp


;------------------------------------------------------------
; PROC: write_attempts
;------------------------------------------------------------
write_attempts proc
    push ax
    push bx
    push cx
    push dx

    add  al, '0'
    mov  att_buf[0], al

    mov  ah, 3Ch
    mov  cx, 0
    mov  dx, offset f_attempts
    int  21h
    jc   wa_end
    mov  bx, ax
    mov  ah, 40h
    mov  cx, 1
    mov  dx, offset att_buf
    int  21h
    mov  ah, 3Eh
    int  21h
wa_end:
    pop  dx
    pop  cx
    pop  bx
    pop  ax
    ret
write_attempts endp


;------------------------------------------------------------
; PROC: reset_attempts
;------------------------------------------------------------
reset_attempts proc
    push ax
    push dx
    mov  ah, 41h
    mov  dx, offset f_attempts
    int  21h
    pop  dx
    pop  ax
    ret
reset_attempts endp


;------------------------------------------------------------
; PROC: str_to_word
;------------------------------------------------------------
str_to_word proc
    push bx
    push cx
    push dx
    mov  ax, 0
    mov  bx, 10
stw_loop:
    mov  cl, [si]
    cmp  cl, 0
    je   stw_done
    cmp  cl, '0'
    jl   stw_done
    cmp  cl, '9'
    jg   stw_done
    mul  bx
    sub  cl, '0'
    mov  ch, 0
    add  ax, cx
    inc  si
    jmp  stw_loop
stw_done:
    pop  dx
    pop  cx
    pop  bx
    ret
str_to_word endp


;------------------------------------------------------------
; PROC: write_audit
;------------------------------------------------------------
write_audit proc
    push ax
    push bx
    push cx
    push dx

    mov  ah, 3Dh
    mov  al, 1
    mov  dx, offset f_audit
    int  21h
    jc   wa2_create

    mov  bx, ax
    mov  ah, 42h
    mov  al, 2
    mov  cx, 0
    mov  dx, 0
    int  21h
    jmp  wa2_write

wa2_create:
    mov  ah, 3Ch
    mov  cx, 0
    mov  dx, offset f_audit
    int  21h
    jc   wa2_end
    mov  bx, ax

wa2_write:
    mov  ah, 40h
    mov  cx, 15
    mov  dx, offset audit_line
    int  21h

    mov  ah, 40h
    mov  si, offset buf_empid
    mov  cx, 0
wa2_idlen:
    mov  al, [si]
    cmp  al, 0
    je   wa2_idlen_done
    inc  cx
    inc  si
    jmp  wa2_idlen
wa2_idlen_done:
    mov  dx, offset buf_empid
    int  21h

    mov  ah, 40h
    mov  cx, 1
    mov  dx, offset pipe
    int  21h

    mov  ah, 40h
    mov  si, offset buf_oldsal
    mov  cx, 0
wa2_olen:
    mov  al, [si]
    cmp  al, 0
    je   wa2_olen_done
    inc  cx
    inc  si
    jmp  wa2_olen
wa2_olen_done:
    mov  dx, offset buf_oldsal
    int  21h

    mov  ah, 40h
    mov  cx, 1
    mov  dx, offset pipe
    int  21h

    mov  ah, 40h
    mov  si, offset buf_newsal
    mov  cx, 0
wa2_nlen:
    mov  al, [si]
    cmp  al, 0
    je   wa2_nlen_done
    inc  cx
    inc  si
    jmp  wa2_nlen
wa2_nlen_done:
    mov  dx, offset buf_newsal
    int  21h

    mov  ah, 40h
    mov  cx, 2
    mov  dx, offset crlf
    int  21h

    mov  ah, 3Eh
    int  21h

wa2_end:
    pop  dx
    pop  cx
    pop  bx
    pop  ax
    ret
write_audit endp

end main