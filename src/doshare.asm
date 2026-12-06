; =====================================================================
;  DOSHARE.COM  -  DoShare Phase 2: NFSv3-Server ueber UDP (Vordergrund)
;  Copyright (C) 2026 struuunz
;  Dieses Programm ist freie Software: Sie koennen es unter den Bedingungen der
;  GNU General Public License Version 3 (oder spaeter) weitergeben und/oder
;  veraendern. Es wird OHNE JEDE GEWAEHRLEISTUNG bereitgestellt.
;  Siehe Datei LICENSE bzw. <https://www.gnu.org/licenses/>.
;  ---------------------------------------------------------------------
;  - Packet Driver suchen, DHCP (wie DSNET)
;  - SHARES.TXT aus dem Programmverzeichnis lesen (Name Pfad RO|RW)
;  - Portmapper (111), MOUNT v3 (635), NFS v3 (2049), nur UDP
;  - ARP, Ping, TCP-SYN wird mit RST beantwortet (schneller UDP-Fallback)
;  - ESC beendet
;
;  Bauen:  nasm -f bin -o DOSHARE.COM doshare.asm
;  Ziel:   386+, MS-DOS 5+/FreeDOS, Packet Driver
; =====================================================================
        cpu 386
        org 100h

NSLOT    equ 8
SLOTSZ   equ 1520
MAXSH    equ 8
SHREC    equ 80                 ; Name(10) Pfad(66) RO(1) ...
FHLEN    equ 64
MAXDATA  equ 1024
RMAX     equ 8192             ; max. READ/WRITE-Block
REASM    equ 8448             ; Reassemblierpuffer (XMS)
XMSKB    equ 9
wscratch equ txbuf+480
REPLYMAX equ 1472
TIMEOUT  equ 73
PORT_MNT equ 635

%macro BSW 0
        xchg al,ah
        rol eax,16
        xchg al,ah
%endmacro

section .text
start:
        cld
        mov dx,msg_banner
        call puts
        call parse_cmdline
        cmp byte [cmd_unload],0
        jne do_unload
        mov ax,0D500h           ; schon geladen?
        xor bx,bx
        int 2Fh
        cmp al,0FFh
        jne .notres
        mov dx,msg_already
        call puts
        jmp exit_err
.notres:
        mov dx,dta
        mov ah,1Ah
        int 21h

        call load_shares
        jc exit_err

        call find_pd
        push cs
        pop es
        jnc .found
        mov dx,msg_nopd
        call puts
        jmp exit_err
.found:
        mov [pd_vec],al
        mov dx,msg_pd
        call puts
        call print_hex8
        mov dx,msg_h
        call puts

        mov si,type_ip
        call reg_type
        jc err_access
        mov [h_ip],ax
        mov byte [have_ip],1
        mov si,type_arp
        call reg_type
        jc err_access
        mov [h_arp],ax
        mov byte [have_arp],1

        mov ah,6
        mov bx,[h_ip]
        push cs
        pop es
        mov di,mymac
        mov cx,6
        call call_pd
        jc err_mac
        mov dx,msg_mac
        call puts
        mov si,mymac
        call print_mac
        call crlf

        call install_vec

        push es
        xor ax,ax
        mov es,ax
        mov eax,[es:46Ch]
        pop es
        xor eax,[mymac+2]
        mov [xid],eax

        mov dx,msg_disc
        call puts
        mov byte [state],0
        mov al,1
        call send_dhcp

main_loop:
        push cs
        pop es
        call poll_rx
        cmp byte [state],2
        je go_tsr
        call get_tick
        sub ax,[last_tick]
        cmp ax,TIMEOUT
        jb .kb
        mov dx,msg_retry
        call puts
        mov byte [state],0
        mov al,1
        call send_dhcp
.kb:
        mov ah,1
        int 16h
        jz main_loop
        xor ah,ah
        int 16h
        cmp al,27
        jne main_loop
        mov dx,msg_abort
        call puts
        call release
        call restore_vec
        mov ax,4C01h
        int 21h

; ------------------------------- resident werden ---------------------
go_tsr:
        call xms_init
        mov byte [busy],1
        mov ah,34h              ; InDOS-Flag (Byte davor: Critical-Error-Flag)
        int 21h
        mov [indos],bx
        mov [indos+2],es
        push cs
        pop es
        call restore_vec
        mov al,08h
        mov di,old08
        mov dx,int08
        call hook
        mov al,13h
        mov di,old13
        mov dx,int13
        call hook
        mov al,28h
        mov di,old28
        mov dx,int28
        call hook
        mov al,2Fh
        mov di,old2f
        mov dx,int2f
        call hook
        mov es,[2Ch]            ; Environment freigeben
        mov ah,49h
        int 21h
        push cs
        pop es
        mov dx,msg_tsr
        call puts
        mov eax,res_end
        add eax,15
        and al,0F0h
        call print_dec32
        mov dx,msg_bytes
        call puts
        mov byte [quiet],1
        mov word [2Ch],0
        mov dx,res_end
        add dx,15
        shr dx,4
        mov byte [busy],0
        mov ax,3100h
        int 21h

; AL = Vektor, DI = Ablage alter Vektor, DX = neuer Handler
hook:   push ax
        mov ah,35h
        int 21h
        mov [di],bx
        mov [di+2],es
        pop ax
        push cs
        pop es
        mov ah,25h
        int 21h
        ret

; ------------------------------- Entladen (/U) -----------------------
do_unload:
        mov ax,0D500h
        xor bx,bx
        int 2Fh
        cmp al,0FFh
        je .found
        mov dx,msg_notres
        call puts
        jmp exit_err
.found: mov [resseg],bx
        mov si,unload_tab
.chk:   lodsb
        or al,al
        jz .ok
        mov ah,35h
        int 21h
        lodsw
        cmp bx,ax
        jne .busy
        mov ax,es
        cmp ax,[resseg]
        jne .busy
        jmp .chk
.busy:  mov dx,msg_nounl
        call puts
        jmp exit_err
.ok:    mov es,[resseg]
        mov byte [es:busy],1    ; Hintergrundarbeit stoppen
        mov al,[es:pd_vec]
        mov [pd_vec],al
        cmp byte [es:have_arp],0
        je .u1
        mov bx,[es:h_arp]
        mov ah,3
        call call_pd
.u1:    mov es,[resseg]
        cmp byte [es:have_ip],0
        je .u2
        mov bx,[es:h_ip]
        mov ah,3
        call call_pd
.u2:    mov es,[resseg]
        cmp byte [es:have_xms],0
        je .nx
        mov dx,[es:xms_handle]
        push dx
        mov ax,4310h
        int 2Fh
        mov [xms_entry],bx
        mov [xms_entry+2],es
        pop dx
        mov ah,0Ah
        call far [xms_entry]
.nx:    mov es,[resseg]
        push ds
        mov ds,[resseg]
        lds dx,[old08]
        mov ax,2508h
        int 21h
        mov ds,[cs:resseg]
        lds dx,[old13]
        mov ax,2513h
        int 21h
        mov ds,[cs:resseg]
        lds dx,[old28]
        mov ax,2528h
        int 21h
        mov ds,[cs:resseg]
        lds dx,[old2f]
        mov ax,252Fh
        int 21h
        pop ds
        mov es,[resseg]
        mov ah,49h
        int 21h
        push cs
        pop es
        mov dx,msg_unl
        call puts
        mov ax,4C00h
        int 21h

; ------------------------------- residente Handler -------------------
int2f:  cmp ax,0D500h
        jne .ch
        mov al,0FFh
        mov bx,cs
        iret
.ch:    jmp far [cs:old2f]

int13:  inc byte [cs:in13]
        pushf
        call far [cs:old13]
        pushf
        dec byte [cs:in13]
        popf
        retf 2

int08:  pushf
        call far [cs:old08]
        inc dword [cs:ticks]
        push eax
        mov eax,[cs:ticks]
        cmp eax,[cs:renew_at]
        jb .n
        mov byte [cs:renew_due],1
.n:     pop eax
        push ax
        mov al,1                ; InDOS muss 0 sein
        jmp bg_try

int28:  pushf
        call far [cs:old28]
        push ax
        mov al,2                ; im DOS-Leerlauf darf InDOS 1 sein
bg_try:
        cmp byte [cs:busy],0
        jne .x
        push bx
        push ds
        movzx bx,byte [cs:rx_r]
        cmp byte [cs:rx_rdy+bx],0
        jne .chk
        cmp byte [cs:renew_due],0
        je .y
.chk:   lds bx,[cs:indos]
        cmp byte [bx-1],0       ; Critical Error aktiv?
        jne .y
        cmp [bx],al
        jae .y
        cmp byte [cs:in13],0    ; BIOS-Plattenzugriff aktiv?
        jne .y
        mov al,0Bh              ; 8259: laeuft noch eine andere ISR?
        out 20h,al
        in al,20h
        mov ah,al
        mov al,0Ah
        out 20h,al
        or ah,ah
        jnz .y
        pop ds
        pop bx
        pop ax
        pushad
        push ds
        push es
        call bg_work
        pop es
        pop ds
        popad
        iret
.y:     pop ds
        pop bx
.x:     pop ax
        iret

; Kontextwechsel: eigener Stack, PSP, DTA, INT 23h/24h
bg_work:
        mov byte [cs:busy],1
        mov [cs:old_ss],ss
        mov [cs:old_sp],sp
        cli
        mov ax,cs
        mov ss,ax
        mov sp,stack_top
        sti
        cld
        mov ds,ax
        mov es,ax
        mov ah,51h
        int 21h
        mov [save_psp],bx
        mov bx,cs
        mov ah,50h
        int 21h
        mov ah,2Fh
        int 21h
        mov [save_dta],bx
        mov [save_dta+2],es
        push cs
        pop es
        mov dx,dta
        mov ah,1Ah
        int 21h
        call install_vec
        cmp byte [renew_due],0
        je .nr
        mov byte [renew_due],0
        call do_renew
.nr:    mov cx,NSLOT
.l:     push cx
        push cs
        pop es
        call poll_rx
        pop cx
        loop .l
        call restore_vec
        push ds
        lds dx,[save_dta]
        mov ah,1Ah
        int 21h
        pop ds
        mov bx,[save_psp]
        mov ah,50h
        int 21h
        cli
        mov ss,[cs:old_ss]
        mov sp,[cs:old_sp]
        sti
        mov byte [cs:busy],0
        ret

err_access:
        mov dx,msg_eacc
        jmp err_code
err_mac:
        mov dx,msg_emac
err_code:
        call puts
        mov al,dh
        call print_hex8
        call crlf
        call release
exit_err:
        mov ax,4C01h
        int 21h

release:
        cmp byte [have_arp],0
        je .r1
        mov ah,3
        mov bx,[h_arp]
        call call_pd
        mov byte [have_arp],0
.r1:    cmp byte [have_ip],0
        je .r2
        mov ah,3
        mov bx,[h_ip]
        call call_pd
        mov byte [have_ip],0
.r2:    ret

install_vec:
        mov ax,3523h
        int 21h
        mov [old23],bx
        mov [old23+2],es
        mov ax,3524h
        int 21h
        mov [old24],bx
        mov [old24+2],es
        push cs
        pop es
        mov dx,int23
        mov ax,2523h
        int 21h
        mov dx,int24
        mov ax,2524h
        int 21h
        mov byte [have_vec],1
        ret

restore_vec:
        cmp byte [have_vec],0
        je .r
        push ds
        lds dx,[cs:old23]
        mov ax,2523h
        int 21h
        pop ds
        push ds
        lds dx,[cs:old24]
        mov ax,2524h
        int 21h
        pop ds
.r:     ret

int23:  iret
int24:  mov al,3                ; Fehler -> "Fail" statt Abbruch-Abfrage
        iret

; ------------------------------- Packet Driver -----------------------
call_pd:
        db 0CDh
pd_vec: db 60h
        ret

check_vec:
        push ax
        mov ah,35h
        int 21h
        lea di,[bx+3]
        mov si,pd_sig
        mov cx,8
        repe cmpsb
        pop ax
        jne .no
        clc
        ret
.no:    stc
        ret

find_pd:
        mov al,[cmd_int]
        or al,al
        jz .scan
        jmp check_vec
.scan:  mov al,60h
.l:     call check_vec
        jnc .ok
        inc al
        cmp al,81h
        jb .l
        mov al,20h
.l2:    call check_vec
        jnc .ok
        inc al
        jnz .l2
        stc
.ok:    ret

reg_type:
        mov ax,0201h
        mov bx,0FFFFh
        xor dl,dl
        mov cx,2
        push cs
        pop es
        mov di,receiver
        jmp call_pd

; Empfangs-Upcall: Ring mit NSLOT Puffern
receiver:
        or ax,ax
        jnz .second
        cmp cx,SLOTSZ
        ja .drop
        push bx
        movzx bx,byte [cs:rx_w]
        cmp byte [cs:rx_rdy+bx],0
        jne .dropb
        mov [cs:rx_cur],bl
        push dx
        mov ax,SLOTSZ
        mul bx
        add ax,slots
        mov di,ax
        pop dx
        push cs
        pop es
        pop bx
        retf
.dropb: pop bx
.drop:  xor di,di
        mov es,di
        retf
.second:
        push bx
        movzx bx,byte [cs:rx_cur]
        push bx
        shl bx,1
        mov [cs:rx_ln+bx],cx
        pop bx
        mov byte [cs:rx_rdy+bx],1
        inc bl
        and bl,NSLOT-1
        mov [cs:rx_w],bl
        pop bx
        retf

poll_rx:
        movzx bx,byte [rx_r]
        cmp byte [rx_rdy+bx],1
        jne .no
        push bx
        mov ax,SLOTSZ
        mul bx
        add ax,slots
        mov si,ax
        shl bx,1
        mov cx,[rx_ln+bx]
        mov [rx_len],cx
        mov di,rxbuf
        rep movsb
        pop bx
        mov byte [rx_rdy+bx],0
        inc bl
        and bl,NSLOT-1
        mov [rx_r],bl
        call handle_packet
.no:    ret

send_tx:
        push cs
        pop es
        cmp cx,60
        jae .ok
        mov di,txbuf
        add di,cx
        neg cx
        add cx,60
        xor al,al
        rep stosb
        mov cx,60
.ok:    mov si,txbuf
        mov ah,4
        jmp call_pd

; ------------------------------- DHCP --------------------------------
send_dhcp:
        mov [cur_type],al
        push cs
        pop es
        mov di,txbuf
        mov cx,342
        xor al,al
        rep stosb
        mov di,txbuf
        mov al,0FFh
        mov cx,6
        rep stosb
        mov si,mymac
        mov cx,6
        rep movsb
        mov word [txbuf+12],0008h
        mov byte [txbuf+14],45h
        mov word [txbuf+16],4801h
        mov byte [txbuf+22],64
        mov byte [txbuf+23],17
        mov dword [txbuf+30],0FFFFFFFFh
        cmp byte [cur_renew],0
        je .nren
        mov eax,[myip]
        mov [txbuf+26],eax      ; Absender = eigene IP
        mov [txbuf+54],eax      ; ciaddr
.nren:  mov si,txbuf+14
        mov cx,20
        call cksum
        mov [txbuf+24],ax
        mov word [txbuf+34],4400h
        mov word [txbuf+36],4300h
        mov word [txbuf+38],3401h
        mov dword [txbuf+42],00060101h
        mov eax,[xid]
        mov [txbuf+46],eax
        mov word [txbuf+52],0080h
        mov si,mymac
        mov di,txbuf+70
        mov cx,6
        rep movsb
        mov dword [txbuf+278],63538263h
        mov di,txbuf+282
        mov al,53
        stosb
        mov al,1
        stosb
        mov al,[cur_type]
        stosb
        mov al,61
        stosb
        mov al,7
        stosb
        mov al,1
        stosb
        mov si,mymac
        mov cx,6
        rep movsb
        mov si,opt_host
        mov cx,opt_host_len
        rep movsb
        cmp byte [cur_type],3
        jne .noreq
        cmp byte [cur_renew],0
        jne .noreq
        mov al,50
        stosb
        mov al,4
        stosb
        mov eax,[offerip]
        stosd
        mov al,54
        stosb
        mov al,4
        stosb
        mov eax,[srvid]
        stosd
.noreq: mov si,opt_params
        mov cx,opt_params_len
        rep movsb
        mov al,255
        stosb
        mov cx,342
        call send_tx
        call get_tick
        mov [last_tick],ax
        ret

; ------------------------------- Paketverteilung ---------------------
handle_packet:
        mov ax,[rxbuf+12]
        cmp ax,0608h
        je do_arp
        cmp ax,0008h
        jne hp_ret
        mov al,[rxbuf+14]
        mov ah,al
        and ah,0F0h
        cmp ah,40h
        jne hp_ret
        and ax,000Fh
        shl ax,2
        mov [ihl],ax
        mov bx,ax
        add bx,rxbuf+14
        mov ax,[rxbuf+20]
        test ax,0FF3Fh          ; Fragment? -> zusammensetzen
        jnz do_frag
        mov al,[rxbuf+23]
        cmp al,17
        je do_udp
        cmp al,1
        je do_icmp
        cmp al,6
        je do_tcp
hp_ret: ret

do_arp:
        cmp byte [state],2
        jne hp_ret
        cmp word [rxbuf+20],0100h
        jne hp_ret
        mov eax,[rxbuf+38]
        cmp eax,[myip]
        jne hp_ret
        push cs
        pop es
        mov si,rxbuf+22
        mov di,txbuf
        mov cx,6
        rep movsb
        mov si,mymac
        mov cx,6
        rep movsb
        mov word [txbuf+12],0608h
        mov dword [txbuf+14],00080100h
        mov dword [txbuf+18],02000406h
        mov si,mymac
        mov di,txbuf+22
        mov cx,6
        rep movsb
        mov eax,[myip]
        mov [txbuf+28],eax
        mov si,rxbuf+22
        mov di,txbuf+32
        mov cx,6
        rep movsb
        mov eax,[rxbuf+28]
        mov [txbuf+38],eax
        mov cx,42
        jmp send_tx

do_icmp:
        cmp byte [state],2
        jne hp_ret
        mov eax,[rxbuf+30]
        cmp eax,[myip]
        jne hp_ret
        cmp byte [bx],8
        jne hp_ret
        mov ax,[rxbuf+16]
        xchg al,ah
        mov [iptot],ax
        mov cx,ax
        add cx,14
        cmp cx,[rx_len]
        ja hp_ret
        mov [txlen],cx
        push cs
        pop es
        mov si,rxbuf
        mov di,txbuf
        rep movsb
        call eth_ip_swap
        mov word [txbuf+24],0
        mov si,txbuf+14
        mov cx,[ihl]
        call cksum
        mov [txbuf+24],ax
        mov di,bx
        add di,txbuf-rxbuf
        mov byte [di],0
        mov word [di+2],0
        mov si,di
        mov cx,[iptot]
        sub cx,[ihl]
        call cksum
        mov [di+2],ax
        mov cx,[txlen]
        jmp send_tx

; Ethernet- und IP-Adressen fuer eine Antwort in txbuf setzen
eth_ip_swap:
        push cs
        pop es
        mov si,rxbuf+6
        mov di,txbuf
        mov cx,6
        rep movsb
        mov si,mymac
        mov cx,6
        rep movsb
        mov eax,[rxbuf+26]
        mov [txbuf+30],eax
        mov eax,[myip]
        mov [txbuf+26],eax
        mov byte [txbuf+22],64
        ret

; TCP: auf SYN mit RST antworten (DoShare kann nur UDP)
do_tcp:
        cmp byte [state],2
        jne hp_ret
        mov eax,[rxbuf+30]
        cmp eax,[myip]
        jne hp_ret
        mov al,[bx+13]
        test al,04h
        jnz hp_ret
        test al,02h
        jz hp_ret
        call eth_ip_swap
        mov word [txbuf+12],0008h
        mov word [txbuf+14],0045h
        mov word [txbuf+16],2800h        ; 40 Bytes
        mov dword [txbuf+18],0
        mov byte [txbuf+23],6
        mov word [txbuf+24],0
        mov si,txbuf+14
        mov cx,20
        call cksum
        mov [txbuf+24],ax
        mov ax,[bx+2]
        mov [txbuf+34],ax
        mov ax,[bx]
        mov [txbuf+36],ax
        mov dword [txbuf+38],0
        mov eax,[bx+4]
        BSW
        inc eax
        BSW
        mov [txbuf+42],eax
        mov word [txbuf+46],1450h        ; Offset 5, RST+ACK
        mov dword [txbuf+48],0
        mov word [txbuf+52],0
        ; Pseudo-Header-Pruefsumme
        mov eax,[txbuf+26]
        mov [pseudo],eax
        mov eax,[txbuf+30]
        mov [pseudo+4],eax
        mov dword [pseudo+8],14000600h
        push bx
        xor bx,bx
        mov si,pseudo
        mov cx,12
        call cksum_add
        mov si,txbuf+34
        mov cx,20
        call cksum_add
        mov ax,bx
        not ax
        pop bx
        mov [txbuf+50],ax
        mov cx,54
        jmp send_tx

do_udp:
        mov ax,[bx+2]
        cmp ax,4400h            ; Port 68: DHCP
        je do_dhcp
        cmp byte [state],2
        jne hp_ret
        mov eax,[rxbuf+30]
        cmp eax,[myip]
        jne hp_ret
        mov ax,[bx+2]
        cmp ax,6F00h            ; 111
        je .rpc
        cmp ax,7B02h            ; 635
        je .rpc
        cmp ax,0108h            ; 2049
        jne hp_ret
.rpc:   call allow_ok
        jc hp_ret
        mov ax,[bx+4]
        xchg al,ah
        mov bp,bx
        add bp,ax
        mov ax,rxbuf
        add ax,[rx_len]
        cmp bp,ax
        ja hp_ret
        mov [dg_end],bp
        lea si,[bx+8]
        jmp handle_rpc

do_dhcp:
        lea di,[bx+8]
        mov bp,rxbuf
        add bp,[rx_len]
        lea ax,[di+240]
        cmp ax,bp
        ja hp_ret
        cmp byte [di],2
        jne hp_ret
        mov eax,[di+4]
        cmp eax,[xid]
        jne hp_ret
        cmp dword [di+236],63538263h
        jne hp_ret
        mov byte [msgtype],0
        xor eax,eax
        mov [t_srv],eax
        mov [t_mask],eax
        mov [t_gw],eax
        mov [t_lease],eax
        lea si,[di+240]
.opt:   cmp si,bp
        jae .end
        lodsb
        cmp al,255
        je .end
        or al,al
        jz .opt
        mov ah,al
        cmp si,bp
        jae .end
        lodsb
        movzx cx,al
        mov dx,si
        add dx,cx
        cmp dx,bp
        ja .end
        cmp ah,53
        jne .o1
        mov al,[si]
        mov [msgtype],al
        jmp .next
.o1:    cmp ah,54
        jne .o2
        mov eax,[si]
        mov [t_srv],eax
        jmp .next
.o2:    cmp ah,1
        jne .o3
        mov eax,[si]
        mov [t_mask],eax
        jmp .next
.o3:    cmp ah,3
        jne .o4
        mov eax,[si]
        mov [t_gw],eax
        jmp .next
.o4:    cmp ah,51
        jne .next
        mov eax,[si]
        BSW
        mov [t_lease],eax
.next:  add si,cx
        jmp .opt
.end:
        mov eax,[di+16]
        mov dl,[msgtype]
        cmp byte [state],2
        jne .nb
        cmp byte [renewing],0   ; gebunden: nur ACK auf Verlaengerung
        je hp_ret
        cmp dl,5
        jne hp_ret
        mov byte [renewing],0
        jmp set_renew
.nb:    cmp dl,6
        je .nak
        cmp byte [state],0
        jne .ack
        cmp dl,2
        jne hp_ret
        mov [offerip],eax
        mov eax,[t_srv]
        mov [srvid],eax
        mov byte [state],1
        mov al,3
        jmp send_dhcp
.ack:   cmp byte [state],1
        jne hp_ret
        cmp dl,5
        jne hp_ret
        mov [myip],eax
        mov eax,[t_mask]
        mov [mymask],eax
        mov byte [state],2
        call set_renew
        mov dx,msg_ip
        call puts
        mov si,myip
        call print_ip
        mov dx,msg_mask
        call puts
        mov si,mymask
        call print_ip
        mov dx,msg_ready
        call puts
        ret
.nak:   mov byte [state],0
        mov al,1
        jmp send_dhcp

; IP-Fragment empfangen (nur UDP an uns, IHL 20) -> XMS-Puffer zusammensetzen
do_frag:
        cmp byte [have_xms],0
        je .x
        cmp byte [state],2
        jne .x
        cmp byte [rxbuf+23],17
        jne .x
        mov eax,[rxbuf+30]
        cmp eax,[myip]
        jne .x
        cmp word [ihl],20
        jne .x
        mov ax,[rxbuf+16]
        xchg al,ah
        sub ax,20
        jbe .x
        mov [fr_len],ax
        mov ax,[rxbuf+20]
        xchg al,ah
        mov dx,ax
        and ax,1FFFh
        shl ax,3
        mov [fr_off],ax
        mov ax,[rxbuf+18]
        cmp ax,[fr_id]
        jne .new
        mov eax,[rxbuf+26]
        cmp eax,[fr_src]
        je .same
.new:   mov ax,[rxbuf+18]
        mov [fr_id],ax
        mov eax,[rxbuf+26]
        mov [fr_src],eax
        mov word [fr_got],0
        mov word [fr_total],0
        mov byte [fr_first],0
.same:  mov ax,[fr_off]
        add ax,[fr_len]
        jc .x
        cmp ax,REASM
        ja .x
        test dh,20h
        jnz .mf
        mov [fr_total],ax
.mf:    movzx eax,word [fr_off]
        mov si,bx
        mov cx,[fr_len]
        call xms_put
        mov ax,[fr_len]
        add [fr_got],ax
        cmp word [fr_off],0
        jne .nf
        push cs
        pop es
        mov si,rxbuf
        mov di,fr_hdr
        mov cx,34
        rep movsb
        mov byte [fr_first],1
.nf:    cmp byte [fr_first],0
        je .x
        mov ax,[fr_total]
        or ax,ax
        jz .x
        cmp [fr_got],ax
        jb .x
        ; vollstaendig
        mov [dg_total],ax
        mov dword [fr_src],0
        mov word [fr_got],0
        mov word [fr_total],0
        mov byte [fr_first],0
        push cs
        pop es
        mov si,fr_hdr
        mov di,rxbuf
        mov cx,34
        rep movsb
        mov cx,[dg_total]
        cmp cx,1480
        jbe .c
        mov cx,1480
.c:     mov [dg_part],cx
        xor eax,eax
        mov di,rxbuf+34
        call xms_get
        mov bx,rxbuf+34
        cmp word [bx+2],0108h   ; nur NFS (2049)
        jne .x
        mov bp,rxbuf+34
        add bp,[dg_part]
        mov ax,rxbuf+34
        add ax,[dg_total]
        mov [dg_end],ax
        call allow_ok
        jc .x
        mov byte [dg_xms],1
        lea si,[bx+8]
        call handle_rpc
        mov byte [dg_xms],0
.x:     ret

; ------------------------------- XMS ---------------------------------
xms_init:
        mov ax,4300h
        int 2Fh
        cmp al,80h
        jne .no
        mov ax,4310h
        int 2Fh
        mov [xms_entry],bx
        mov [xms_entry+2],es
        push cs
        pop es
        mov ah,09h
        mov dx,XMSKB
        call far [xms_entry]
        or ax,ax
        jz .no
        mov [xms_handle],dx
        mov byte [have_xms],1
        mov dword [fsinfo_tab+12],RMAX
        mov dword [fsinfo_tab+16],RMAX
        mov dx,msg_xms
        jmp puts
.no:    push cs
        pop es
        mov dx,msg_noxms
        jmp puts

; EAX = XMS-Offset, SI = Quelle, CX = Laenge
xms_put:
        mov [xm_do],eax
        movzx eax,cx
        inc eax
        and al,0FEh
        mov [xm_len],eax
        mov word [xm_sh],0
        mov [xm_so],si
        mov [xm_so+2],ds
        mov ax,[xms_handle]
        mov [xm_dh],ax
        jmp xms_call

; EAX = XMS-Offset, DI = Ziel, CX = Laenge
xms_get:
        mov [xm_so],eax
        movzx eax,cx
        inc eax
        and al,0FEh
        mov [xm_len],eax
        mov ax,[xms_handle]
        mov [xm_sh],ax
        mov word [xm_dh],0
        mov [xm_do],di
        mov [xm_do+2],ds
xms_call:
        push si
        push bx
        mov si,xm_len
        mov ah,0Bh
        call far [xms_entry]
        pop bx
        pop si
        ret



; ------------------------------- Lease, Filter, Zeit -----------------
; Verlaengerung nach halber Lease-Zeit planen (t_lease in Sekunden)
set_renew:
        mov eax,[t_lease]
        cmp eax,0FFFFFFFFh
        jne .f
        mov dword [renew_at],0FFFFFFFFh
        ret
.f:     cmp eax,40000000
        jbe .k
        mov eax,40000000
.k:     cmp eax,60
        jae .k2
        mov eax,60
.k2:    imul eax,eax,91
        xor edx,edx
        mov ecx,10              ; Lease/2 * 18,2 Ticks = Lease*91/10
        div ecx
        add eax,[ticks]
        mov [renew_at],eax
        ret

do_renew:
        mov byte [renewing],1
        mov byte [cur_renew],1
        mov al,3
        call send_dhcp
        mov byte [cur_renew],0
        mov eax,[ticks]
        add eax,1092            ; ohne Antwort: in 60 s erneut
        mov [renew_at],eax
        ret

; Absender (rxbuf+26) gegen ALLOW-Liste pruefen, CF = abgelehnt
allow_ok:
        cmp byte [n_allow],0
        je .ok
        push bx
        push cx
        movzx cx,byte [n_allow]
        xor bx,bx
.l:     mov eax,[rxbuf+26]
        and eax,[allow_mask+bx]
        cmp eax,[allow_net+bx]
        je .okp
        add bx,4
        loop .l
        pop cx
        pop bx
        stc
        ret
.okp:   pop cx
        pop bx
.ok:    clc
        ret

; SI -> Ziffern -> AX, CF wenn keine Ziffer
parse_num:
        push bx
        push cx
        xor ax,ax
        xor cx,cx
.l:     mov bl,[si]
        sub bl,'0'
        cmp bl,9
        ja .e
        imul ax,ax,10
        xor bh,bh
        add ax,bx
        inc si
        inc cx
        jmp .l
.e:     cmp cx,1
        pop cx
        pop bx
        ret

; SI -> a.b.c.d -> EAX (Netzwerk-Reihenfolge), CF bei Fehler
parse_ip:
        push bx
        xor bx,bx
.o:     call parse_num
        jc .err
        cmp ax,255
        ja .err
        mov [ip_tmp+bx],al
        inc bx
        cmp bx,4
        je .d
        cmp byte [si],'.'
        jne .err
        inc si
        jmp .o
.d:     mov eax,[ip_tmp]
        pop bx
        clc
        ret
.err:   pop bx
        stc
        ret

; EAX = Unix-Zeit -> AX = DOS-Datum, DX = DOS-Zeit (mit TZ-Versatz)
unix2dos:
        push ebx
        push ecx
        push esi
        add eax,[tz_sec]
        cmp eax,315532800
        jae .ok
        mov eax,315532800
.ok:    xor edx,edx
        mov ebx,86400
        div ebx
        push edx
        mov ecx,1970
.y:     mov ebx,365
        test ecx,3
        jnz .ny
        inc ebx
.ny:    cmp eax,ebx
        jb .yd
        sub eax,ebx
        inc ecx
        jmp .y
.yd:    mov esi,12
.m:     movzx ebx,word [esi*2+cumdays-2]
        cmp esi,2
        jbe .nl
        test ecx,3
        jnz .nl
        inc ebx
.nl:    cmp eax,ebx
        jae .mf
        dec esi
        jmp .m
.mf:    sub eax,ebx
        inc eax
        sub ecx,1980
        cmp ecx,127
        jbe .yc
        mov ecx,127
.yc:    shl ecx,9
        shl esi,5
        or ecx,esi
        or ecx,eax
        mov [t_dt],cx
        pop eax
        xor edx,edx
        mov ebx,3600
        div ebx
        mov ecx,eax
        shl ecx,11
        mov eax,edx
        xor edx,edx
        mov ebx,60
        div ebx
        shl eax,5
        or ecx,eax
        shr edx,1
        or ecx,edx
        mov dx,cx
        mov ax,[t_dt]
        pop esi
        pop ecx
        pop ebx
        ret

; ------------------------------- ONC RPC -----------------------------
; SI = UDP-Nutzdaten, BP = Ende, BX = UDP-Header
handle_rpc:
        mov [rpc_bx],bx
        mov byte [argerr],0
        mov byte [self_sent],0
        lea ax,[si+24]
        cmp ax,bp
        ja .drop
        mov eax,[si]
        mov [rpc_xid],eax
        add si,4
        call get32
        or eax,eax
        jnz .drop
        call get32
        cmp eax,2
        jne .drop
        call get32
        mov [rpc_prog],eax
        call get32
        mov [rpc_vers],eax
        call get32
        mov [rpc_proc],eax
        call skip_auth
        call skip_auth
        cmp byte [argerr],0
        jne .drop
        push cs
        pop es
        mov di,txbuf+42
        mov eax,[rpc_xid]
        stosd
        mov eax,1
        call put32
        call put0
        call put0
        call put0
        mov [acc_pos],di
        call put0
        mov eax,[rpc_prog]
        cmp eax,100000
        je .pmap
        cmp eax,100005
        je .mnt
        cmp eax,100003
        je .nfs
        mov di,[acc_pos]
        mov eax,1               ; PROG_UNAVAIL
        call put32
        jmp .send
.pmap:  call do_pmap
        jmp .fin
.mnt:   call do_mount
        jmp .fin
.nfs:   call do_nfs
.fin:   cmp byte [argerr],0
        je .send
        mov di,[acc_pos]
        mov eax,4               ; GARBAGE_ARGS
        call put32
.send:  cmp byte [self_sent],0
        jne .drop
        call send_udp_reply
.drop:  ret

skip_auth:
        call get32
        call get32
        cmp eax,400
        ja .err
        add ax,3
        and al,0FCh
        add si,ax
        cmp si,bp
        jbe .ok
.err:   mov byte [argerr],1
        mov si,bp
.ok:    ret

rpc_proc_unavail:
        mov di,[acc_pos]
        mov eax,3
        jmp put32

; EAX = Version (low=high)
rpc_mismatch:
        push eax
        mov di,[acc_pos]
        mov eax,2
        call put32
        pop eax
        push eax
        call put32
        pop eax
        jmp put32

send_udp_reply:
        mov cx,di
        sub cx,txbuf+42
        mov [plen],cx
        mov bx,[rpc_bx]
        call eth_ip_swap
        mov word [txbuf+12],0008h
        mov word [txbuf+14],0045h
        mov ax,[plen]
        add ax,28
        xchg al,ah
        mov [txbuf+16],ax
        inc word [ip_id]
        mov ax,[ip_id]
        mov [txbuf+18],ax
        mov word [txbuf+20],0
        mov byte [txbuf+23],17
        mov word [txbuf+24],0
        mov si,txbuf+14
        mov cx,20
        call cksum
        mov [txbuf+24],ax
        mov ax,[bx+2]
        mov [txbuf+34],ax
        mov ax,[bx]
        mov [txbuf+36],ax
        mov ax,[plen]
        add ax,8
        xchg al,ah
        mov [txbuf+38],ax
        mov word [txbuf+40],0
        mov cx,[plen]
        add cx,42
        jmp send_tx

; ------------------------------- Portmapper --------------------------
do_pmap:
        mov eax,2
        cmp [rpc_vers],eax
        jne rpc_mismatch
        mov eax,[rpc_proc]
        or eax,eax
        jz .r
        cmp eax,3
        jne rpc_proc_unavail
        call get32
        mov [t1],eax
        call get32
        mov [t2],eax
        call get32
        mov [t3],eax
        call get32
        xor eax,eax
        cmp dword [t3],17
        jne .put
        cmp dword [t1],100003
        jne .m
        cmp dword [t2],3
        jne .put
        mov eax,2049
        jmp .put
.m:     cmp dword [t1],100005
        jne .put
        mov eax,PORT_MNT
.put:   call put32
.r:     ret

; ------------------------------- MOUNT -------------------------------
do_mount:
        mov eax,[rpc_vers]
        dec eax
        cmp eax,2
        ja .mis
        mov eax,[rpc_proc]
        or eax,eax
        jz .r
        cmp eax,1
        je .mnt
        cmp eax,2
        je .dump
        cmp eax,3
        je .umnt
        cmp eax,4
        je .r
        cmp eax,5
        je .export
        jmp rpc_proc_unavail
.mis:   mov eax,3
        jmp rpc_mismatch
.dump:  jmp put0
.umnt:  call get_string
        mov dx,msg_umnt
        call puts
        mov si,strbuf
        call print_asciiz
        jmp crlf
.mnt:   call get_string
        cmp byte [argerr],0
        jne .r
        cmp dword [rpc_vers],3
        je .v3
        mov eax,13
        jmp put32
.v3:    mov si,strbuf
.sl:    cmp byte [si],'/'
        jne .s2
        inc si
        jmp .sl
.s2:    call upcase_str
        call find_share
        jnc .ok
        mov eax,2               ; MNT3ERR_NOENT
        jmp put32
.ok:    push si
        mov bx,fh1
        call make_root_fh
        call put0
        mov bx,fh1
        call put_fh
        mov eax,2
        call put32
        mov eax,1
        call put32
        call put0
        mov dx,msg_mnt
        call puts
        pop si
        call print_asciiz
        mov dx,msg_from
        call puts
        mov si,rxbuf+26
        call print_ip
        jmp crlf
.export:
        xor cx,cx
.el:    cmp cl,[nshares]
        jae .ee
        push cx
        mov eax,1
        call put32
        mov ax,SHREC
        mul cl
        add ax,share_tab
        mov si,ax
        push di
        mov di,strbuf
        mov al,'/'
        stosb
        call strcpy
        pop di
        mov si,strbuf
        call put_str
        call put0
        pop cx
        inc cx
        jmp .el
.ee:    call put0
.r:     ret

; SI -> Name (gross) -> AL = Index, CF wenn nicht gefunden
find_share:
        push bx
        push di
        xor cx,cx
.l:     cmp cl,[nshares]
        jae .no
        mov ax,SHREC
        mul cl
        add ax,share_tab
        mov di,ax
        push si
.c:     mov al,[si]
        cmp al,'/'
        jne .c1
        xor al,al
.c1:    cmp al,[di]
        jne .ne
        or al,al
        jz .eq
        inc si
        inc di
        jmp .c
.ne:    pop si
        inc cx
        jmp .l
.eq:    pop si
        mov al,cl
        pop di
        pop bx
        clc
        ret
.no:    pop di
        pop bx
        stc
        ret

; BX = Puffer, AL = Share-Index
make_root_fh:
        push di
        push cx
        push ax
        mov di,bx
        mov cx,FHLEN
        xor al,al
        rep stosb
        pop ax
        mov word [bx],'DS'
        mov [bx+2],al
        pop cx
        pop di
        ret

; ------------------------------- NFS v3 ------------------------------
do_nfs:
        mov eax,3
        cmp [rpc_vers],eax
        jne rpc_mismatch
        mov eax,[rpc_proc]
        cmp eax,21
        ja rpc_proc_unavail
        mov [st_pos],di
        call put0
        mov bx,ax
        shl bx,1
        call [nfs_tab+bx]
        cmp byte [argerr],0
        jne .r
        or ax,ax
        jz .r
        mov di,[st_pos]
        movzx eax,ax
        call put32
        mov bx,[rpc_proc]
        movzx cx,byte [errwords+bx]
        jcxz .r
.z:     call put0
        loop .z
.r:     ret

nfs_null:
        mov di,[st_pos]
        xor ax,ax
        ret

nfs_notsupp:
        mov ax,10004
        ret

nfs_getattr:
        mov bx,fh1
        call get_fh
        or ax,ax
        jnz .r
        call fh_path
        call get_attr
        jc .e
        call put_fattr
        xor ax,ax
        ret
.e:     call dos_err
.r:     ret

nfs_setattr:
        mov bx,fh1
        call get_fh
        or ax,ax
        jnz .r
        call parse_sattr
        call get32
        or eax,eax
        jz .ng
        call get32
        call get32
.ng:    mov bx,fh1
        call fh_path
        cmp byte [s_sizeset],0
        je .ok
        cmp byte [cur_ro],0
        jne .rofs
        mov dx,pathbuf
        mov ax,3D01h
        int 21h
        jc .err
        mov bx,ax
        mov dx,[s_size]
        mov cx,[s_size+2]
        mov ax,4200h
        int 21h
        jc .errc
        mov ah,40h
        xor cx,cx
        int 21h
        mov ah,3Eh
        int 21h
.ok:    cmp byte [s_mtset],0    ; Aenderungszeit setzen
        je .ok2
        cmp byte [cur_ro],0
        jne .ok2
        call get_attr
        jc .ok2
        cmp byte [a_type],1
        jne .ok2
        mov dx,pathbuf
        mov ax,3D02h
        int 21h
        jnc .op
        mov dx,pathbuf
        mov ax,3D00h
        int 21h
        jc .ok2
.op:    mov bx,ax
        mov eax,[s_mtime]
        call unix2dos
        mov cx,dx
        mov dx,ax
        mov ax,5701h
        int 21h
        mov ah,3Eh
        int 21h
.ok2:   call put0
        call post_attr
        xor ax,ax
        ret
.errc:  push ax
        mov ah,3Eh
        int 21h
        pop ax
.err:   call dos_err
        ret
.rofs:  mov ax,30
.r:     ret

nfs_lookup:
        mov bx,fh1
        call get_fh
        or ax,ax
        jnz .r
        call get_name
        or ax,ax
        jnz .noent
        mov bx,fh1
        call resolve_existing
        or ax,ax
        jnz .r
        mov bx,fh1
        mov dx,fh2
        call fh_child
        or ax,ax
        jnz .noent
        mov bx,fh2
        call fh_path
        call get_attr
        jc .noent
        mov bx,fh2
        call put_fh
        mov eax,1
        call put32
        call put_fattr
        call put0
        xor ax,ax
        ret
.noent: mov ax,2
.r:     ret


nfs_access:
        mov bx,fh1
        call get_fh
        or ax,ax
        jnz .r
        call get32
        mov [t1],eax
        mov bx,fh1
        call fh_path
        call get_attr
        jc .e
        mov eax,1
        call put32
        call put_fattr
        mov ebx,23h
        cmp byte [cur_ro],0
        jne .c
        test byte [a_dattr],1
        jnz .c
        or ebx,1Ch
.c:     mov eax,[t1]
        and eax,ebx
        call put32
        xor ax,ax
        ret
.e:     call dos_err
.r:     ret

nfs_read:
        mov bx,fh1
        call get_fh
        or ax,ax
        jnz .r
        call get32
        call get32
        mov [r_off],eax
        call get32
        cmp eax,RMAX
        jbe .c
        mov eax,RMAX
.c:     mov [r_cnt],ax
        mov bx,fh1
        call fh_path
        call get_attr
        jc .e
        cmp byte [a_type],2
        jne .f
        mov ax,21
        ret
.f:     mov eax,1
        call put32
        call put_fattr
        ; n = min(count, size - offset)
        mov eax,[a_size]
        sub eax,[r_off]
        jae .p
        xor eax,eax
.p:     movzx edx,word [r_cnt]
        cmp eax,edx
        jbe .q
        mov eax,edx
.q:     mov [r_n],ax
        mov ax,di
        sub ax,txbuf+42
        add ax,15
        add ax,[r_n]
        cmp ax,REPLYMAX
        jbe .single
        jmp read_frag
.single:
        mov dx,pathbuf
        mov ax,3D00h
        int 21h
        jc .e
        mov bx,ax
        mov dx,[r_off]
        mov cx,[r_off+2]
        mov ax,4200h
        int 21h
        jc .ec
        mov [cnt_pos],di
        add di,12
        mov dx,di
        mov cx,[r_n]
        mov ah,3Fh
        int 21h
        jc .ec
        mov [r_got],ax
        mov ah,3Eh
        int 21h
        mov di,[cnt_pos]
        movzx eax,word [r_got]
        call put32
        movzx edx,word [r_got]
        mov eax,[r_off]
        add eax,edx
        cmp eax,[a_size]
        setae al
        movzx eax,al
        call put32
        movzx eax,word [r_got]
        call put32
        add di,[r_got]
        mov cx,[r_got]
        neg cx
        and cx,3
        xor al,al
        rep stosb
        xor ax,ax
        ret
.ec:    push ax
        mov ah,3Eh
        int 21h
        pop ax
.e:     call dos_err
.r:     ret

; Grosse READ-Antwort: direkt aus der Datei in IP-Fragmente streamen
read_frag:
        mov dx,pathbuf
        mov ax,3D00h
        int 21h
        jc .e
        mov bx,ax
        mov dx,[r_off]
        mov cx,[r_off+2]
        mov ax,4200h
        int 21h
        jc .ec
        mov [rf_fh],bx
        movzx eax,word [r_n]
        call put32
        movzx edx,word [r_n]
        mov eax,[r_off]
        add eax,edx
        cmp eax,[a_size]
        setae al
        movzx eax,al
        call put32
        movzx eax,word [r_n]
        call put32
        mov [rf_hdr],di
        mov ax,[r_n]
        add ax,3
        and al,0FCh
        mov bx,di
        sub bx,txbuf+34         ; UDP-Header + RPC-Kopf
        add ax,bx
        mov [rf_udplen],ax
        mov ax,[r_n]
        mov [rf_left],ax
        mov word [rf_sent],0
        inc word [ip_id]
        mov bx,[rpc_bx]
        mov ax,[bx+2]
        mov [txbuf+34],ax
        mov ax,[bx]
        mov [txbuf+36],ax
        mov ax,[rf_udplen]
        xchg al,ah
        mov [txbuf+38],ax
        mov word [txbuf+40],0
        ; erstes Fragment
        mov cx,txbuf+34+1480
        sub cx,[rf_hdr]
        mov dx,[rf_hdr]
        call rf_read
        mov ax,1480
        call rf_send
.lp:    mov ax,[rf_udplen]
        sub ax,[rf_sent]
        jz .done
        cmp ax,1480
        jbe .last
        mov ax,1480
.last:  push ax
        mov cx,ax
        mov dx,txbuf+34
        call rf_read
        pop ax
        call rf_send
        jmp .lp
.done:  mov bx,[rf_fh]
        mov ah,3Eh
        int 21h
        mov byte [self_sent],1
        xor ax,ax
        ret
.ec:    push ax
        mov ah,3Eh
        int 21h
        pop ax
.e:     call dos_err
        ret

; CX Bytes an DX bereitstellen: Dateidaten (soweit vorhanden), Rest Nullen
rf_read:
        push cx
        mov ax,[rf_left]
        cmp cx,ax
        jbe .k
        mov cx,ax
.k:     push dx
        jcxz .nr
        mov bx,[rf_fh]
        mov ah,3Fh
        int 21h
        jnc .ok
.nr:    xor ax,ax
.ok:    pop dx
        sub [rf_left],ax
        pop cx
        push cs
        pop es
        mov di,dx
        add di,ax
        sub cx,ax
        xor al,al
        rep stosb
        ret

; AX = IP-Nutzlast dieses Fragments
rf_send:
        push ax
        call eth_ip_swap
        pop ax
        push ax
        mov word [txbuf+12],0008h
        mov word [txbuf+14],0045h
        add ax,20
        xchg al,ah
        mov [txbuf+16],ax
        mov ax,[ip_id]
        mov [txbuf+18],ax
        pop ax
        push ax
        mov dx,[rf_sent]
        add dx,ax
        mov ax,[rf_sent]
        shr ax,3
        cmp dx,[rf_udplen]
        jae .nomf
        or ax,2000h
.nomf:  xchg al,ah
        mov [txbuf+20],ax
        mov byte [txbuf+23],17
        mov word [txbuf+24],0
        mov si,txbuf+14
        mov cx,20
        call cksum
        mov [txbuf+24],ax
        pop ax
        add [rf_sent],ax
        mov cx,ax
        add cx,34
        jmp send_tx

nfs_write:
        mov bx,fh1
        call get_fh
        or ax,ax
        jnz .r
        call get32
        call get32
        mov [r_off],eax
        call get32
        call get32
        call get32
        cmp eax,RMAX
        ja .garb
        mov [w_len],ax
        mov [w_ptr],si
        add ax,si
        cmp ax,[dg_end]
        ja .garb
        cmp byte [argerr],0
        jne .garb
        mov bx,fh1
        call fh_path
        cmp byte [cur_ro],0
        jne .rofs
        mov dx,pathbuf
        mov ax,3D01h
        int 21h
        jc .e
        mov bx,ax
        mov dx,[r_off]
        mov cx,[r_off+2]
        mov ax,4200h
        int 21h
        jc .ec
        ; Teil im konventionellen Puffer
        mov cx,[w_len]
        mov ax,bp
        sub ax,[w_ptr]
        cmp cx,ax
        jbe .one
        mov cx,ax
.one:   mov [w_part],cx
        mov ah,40h
        mov dx,[w_ptr]
        int 21h
        jc .ec
        cmp ax,[w_part]
        jb .nospc_c
        ; Rest aus dem XMS-Reassemblierpuffer
        mov ax,[w_len]
        sub ax,[w_part]
        mov [w_rest],ax
        mov ax,[w_ptr]
        sub ax,rxbuf+34
        add ax,[w_part]
        mov [w_xoff],ax
.lp:    mov cx,[w_rest]
        jcxz .wd
        cmp cx,1024
        jbe .c2
        mov cx,1024
.c2:    push cx
        push di
        movzx eax,word [w_xoff]
        mov di,wscratch
        call xms_get
        pop di
        pop cx
        push cx
        mov dx,wscratch
        mov ah,40h
        int 21h
        pop cx
        jc .ec
        cmp ax,cx
        jb .nospc_c
        add [w_xoff],cx
        sub [w_rest],cx
        jmp .lp
.wd:    mov ah,3Eh
        int 21h
        call put0
        call post_attr
        movzx eax,word [w_len]
        call put32
        mov eax,2               ; FILE_SYNC
        call put32
        call put0
        call put0
        xor ax,ax
        ret
.garb:  mov byte [argerr],1
        mov ax,22
        ret
.nospc_c:
        mov ah,3Eh
        int 21h
        mov ax,28
        ret
.rofs:  mov ax,30
        ret
.ec:    push ax
        mov ah,3Eh
        int 21h
        pop ax
.e:     call dos_err
.r:     ret


nfs_create:
        mov bx,fh1
        call get_fh
        or ax,ax
        jnz .r
        call get_name
        or ax,ax
        jnz .r
        call get32
        mov [t1],eax
        cmp eax,2
        je .excl
        call parse_sattr
        jmp .go
.excl:  call get32
        call get32
        mov byte [s_sizeset],0
.go:    mov bx,fh1
        call resolve_new
        or ax,ax
        jnz .r
        mov bx,fh1
        mov dx,fh2
        call fh_child
        or ax,ax
        jnz .r
        mov bx,fh2
        call fh_path
        cmp byte [cur_ro],0
        jne .rofs
        call get_attr
        jc .new
        cmp dword [t1],0
        jne .exist
        cmp byte [a_type],2
        je .exist
        cmp byte [s_sizeset],0
        je .done
        cmp dword [s_size],0
        jne .done
        mov byte [need_map],0   ; vorhandene Datei: keine neue Zuordnung
.new:   mov dx,pathbuf
        xor cx,cx
        mov ah,3Ch
        int 21h
        jc .e
        mov bx,ax
        mov ah,3Eh
        int 21h
        cmp byte [need_map],0
        je .done
        call lfn_add
.done:  jmp reply_newobj
.exist: mov ax,17
        ret
.rofs:  mov ax,30
        ret
.e:     call dos_err
.r:     ret

; Antwort fuer CREATE/MKDIR: post_op_fh3, post_op_attr, wcc_data
reply_newobj:
        mov eax,1
        call put32
        mov bx,fh2
        call put_fh
        call post_attr
        call put0
        call put0
        xor ax,ax
        ret

nfs_mkdir:
        mov bx,fh1
        call get_fh
        or ax,ax
        jnz .r
        call get_name
        or ax,ax
        jnz .r
        call parse_sattr
        mov bx,fh1
        call resolve_new
        or ax,ax
        jnz .r
        mov bx,fh1
        mov dx,fh2
        call fh_child
        or ax,ax
        jnz .r
        mov bx,fh2
        call fh_path
        cmp byte [cur_ro],0
        jne .rofs
        call get_attr
        jnc .exist
        mov dx,pathbuf
        mov ah,39h
        int 21h
        jc .e
        cmp byte [need_map],0
        je .nm
        call lfn_add
.nm:    jmp reply_newobj
.exist: mov ax,17
        ret
.rofs:  mov ax,30
        ret
.e:     call dos_err
.r:     ret

nfs_remove:
        mov byte [t3],41h
        jmp rm_common
nfs_rmdir:
        mov byte [t3],3Ah
rm_common:
        mov bx,fh1
        call get_fh
        or ax,ax
        jnz .r
        call get_name
        or ax,ax
        jnz .r
        mov bx,fh1
        call resolve_existing
        or ax,ax
        jnz .r
        mov bx,fh1
        mov dx,fh2
        call fh_child
        or ax,ax
        jnz .r
        mov bx,fh2
        call fh_path
        cmp byte [cur_ro],0
        jne .rofs
        mov dx,pathbuf
        mov ah,[t3]
        int 21h
        jc .e
        cmp byte [nm_kind],0
        je .ok
        push si
        mov si,namebuf
        call lfn_del
        pop si
.ok:    call put0
        call put0
        xor ax,ax
        ret
.e:     cmp byte [t3],3Ah
        jne .e2
        cmp ax,5
        jne .e2
        mov ax,66
        ret
.e2:    call dos_err
        ret
.rofs:  mov ax,30
.r:     ret

nfs_rename:
        mov bx,fh1
        call get_fh
        or ax,ax
        jnz .r
        call get_name
        or ax,ax
        jnz .r
        mov bx,fh1
        call resolve_existing
        or ax,ax
        jnz .r
        mov al,[nm_kind]
        mov [kindf],al
        push si
        push di
        mov si,namebuf
        mov di,shortf
        call strcpy
        mov si,dirpath
        mov di,dirf
        call strcpy
        pop di
        pop si
        mov bx,fh1
        mov dx,fh2
        call fh_child
        or ax,ax
        jnz .r
        mov bx,fh3
        call get_fh
        or ax,ax
        jnz .r
        call get_name
        or ax,ax
        jnz .r
        mov bx,fh3
        call set_dir
        mov al,[nm_kind]
        mov [kindt],al
        push si
        push di
        mov si,dirpath
        mov di,dirt
        call strcpy
        mov si,dirpath
        mov di,dirf
        call stricmp
        pop di
        pop si
        mov byte [samedir],0
        jne .nsd
        mov byte [samedir],1
.nsd:   cmp byte [kindt],2
        jne .tsh
        call lfn_find_long      ; Ziel hat schon eine Zuordnung?
        jnc .tsh
        cmp byte [samedir],0
        je .gen
        push si
        push di
        mov si,shortf           ; gleicher Ordner: DOS-Namen behalten
        mov di,namebuf
        call strcpy
        pop di
        pop si
        jmp .tsh
.gen:   call gen_short
        jc .exist
.tsh:   push si
        push di
        mov si,namebuf
        mov di,shortt
        call strcpy
        pop di
        pop si
        mov bx,fh3
        mov dx,fh4
        call fh_child
        or ax,ax
        jnz .r
        mov bx,fh2
        call fh_path
        mov al,[cur_ro]
        mov [t3],al
        push si
        push di
        mov si,pathbuf
        mov di,path2
        call strcpy
        pop di
        pop si
        mov bx,fh4
        call fh_path
        mov al,[cur_ro]
        or al,[t3]
        jnz .rofs
        push si
        push di
        mov si,pathbuf
        mov di,path2
        call stricmp
        pop di
        pop si
        je .maps
        call get_attr
        jc .ren
        cmp byte [a_type],2
        je .ren
        mov dx,pathbuf
        mov ah,41h
        int 21h
.ren:   push di
        mov dx,path2
        mov di,pathbuf
        mov ah,56h
        int 21h
        pop di
        jc .e
.maps:  push si
        push di
        cmp byte [kindf],0
        je .m1
        mov si,dirf
        mov di,dirpath
        call strcpy
        mov si,shortf
        call lfn_del
.m1:    mov si,dirt
        mov di,dirpath
        call strcpy
        mov si,shortt
        call lfn_del
        cmp byte [kindt],0
        je .m2
        mov si,shortt
        mov di,namebuf
        call strcpy
        call lfn_add
.m2:    pop di
        pop si
        call put0
        call put0
        call put0
        call put0
        xor ax,ax
        ret
.exist: mov ax,17
        ret
.e:     cmp ax,11h
        jne .e2
        mov ax,18
        ret
.e2:    call dos_err
        ret
.rofs:  mov ax,30
.r:     ret


nfs_readdirplus:
        mov byte [rd_plus],1
        jmp rd_common
nfs_readdir:
        mov byte [rd_plus],0
rd_common:
        mov bx,fh1
        call get_fh
        or ax,ax
        jnz .r
        call get32
        call get32
        mov [rd_cookie],eax
        call get32
        call get32
        call get32
        cmp byte [rd_plus],0
        je .np
        call get32
.np:    mov [rd_max],eax
        mov bx,fh1
        call fh_path
        call get_attr
        jc .e
        cmp byte [a_type],2
        je .isdir
        mov ax,20
        ret
.isdir: mov eax,1
        call put32
        call put_fattr
        call put0
        call put0
        mov eax,[rd_max]
        cmp eax,REPLYMAX
        jbe .k
        mov eax,REPLYMAX
.k:     add ax,txbuf+42-12
        mov [rd_limit],ax
        push si
        push di
        mov si,pathbuf
        mov di,srchbuf
        call strcpy
        cmp byte [di-1],'\'
        je .bs
        mov al,'\'
        stosb
.bs:    mov si,s_wild
        call strcpy
        pop di
        pop si
        pusha
        mov si,pathbuf
        mov di,dirpath
        call strcpy
        mov byte [rd_map],0
        call map_open           ; DOSHARE.LFN fuer die ganze Liste offen halten
        jc .nomap
        mov byte [rd_map],1
.nomap: popa
        mov dword [rd_n],0
        mov byte [rd_cnt],0
        mov byte [rd_eof],0
        mov dx,srchbuf
        mov cx,37h
        mov ah,4Eh
        int 21h
        jc .dosend
.ent:   cmp byte [dta+1Eh],'.'
        je .next
        push si
        push di
        mov si,dta+1Eh
        mov di,s_lfn
        call stricmp
        je .skp
        mov di,s_tmp
        call stricmp
.skp:   pop di
        pop si
        je .next
        inc dword [rd_n]
        mov eax,[rd_n]
        cmp eax,[rd_cookie]
        jbe .next
        mov byte [rd_long],0
        xor cx,cx
        cmp byte [rd_map],0
        je .nol
        push si
        mov si,dta+1Eh
        call lfn_scan_short
        pop si
        jc .nol
        mov byte [rd_long],1
        push si
        mov si,longbuf
.ll:    lodsb
        inc cx
        or al,al
        jnz .ll
        pop si
.nol:   mov ax,di
        add ax,cx
        add ax,40
        cmp byte [rd_plus],0
        je .sz
        add ax,160
.sz:    cmp ax,[rd_limit]
        ja .full
        inc byte [rd_cnt]
        mov eax,1
        call put32
        push si
        push di
        mov si,pathbuf
        mov di,cpath
        call strcpy
        cmp byte [di-1],'\'
        je .bs2
        mov al,'\'
        stosb
.bs2:   mov si,dta+1Eh
        call strcpy
        mov si,cpath
        call hash
        mov [a_fileid],eax
        pop di
        pop si
        call put0
        mov eax,[a_fileid]
        call put32
        push si
        cmp byte [rd_long],0
        je .sn
        mov si,longbuf
        call put_str
        jmp .sn2
.sn:    mov si,dta+1Eh
        call put_name_lc
.sn2:   pop si
        call put0
        mov eax,[rd_n]
        call put32
        cmp byte [rd_plus],0
        je .next
        call dta_to_attr
        mov eax,1
        call put32
        call put_fattr
        push si
        push di
        mov si,dta+1Eh
        mov di,namebuf
        call strcpy
        pop di
        pop si
        mov bx,fh1
        mov dx,fh2
        call fh_child
        or ax,ax
        jnz .nofh
        mov eax,1
        call put32
        mov bx,fh2
        call put_fh
        jmp .next
.nofh:  call put0
.next:  mov ah,4Fh
        int 21h
        jnc .ent
.dosend:
        call rd_closemap
        cmp ax,3
        jne .eof
        cmp byte [rd_cnt],0
        jne .eof
        mov ax,2
        ret
.eof:   mov byte [rd_eof],1
.full:  call rd_closemap
        cmp byte [rd_cnt],0
        jne .wr
        cmp byte [rd_eof],0
        jne .wr
        mov ax,10005            ; TOOSMALL
        ret
.wr:    call put0
        movzx eax,byte [rd_eof]
        call put32
        xor ax,ax
        ret
.e:     call dos_err
.r:     ret

nfs_fsstat:
        call attr_hdr
        or ax,ax
        jnz .r
        mov dl,[pathbuf]
        sub dl,'A'-1
        mov ah,36h
        int 21h
        cmp ax,0FFFFh
        jne .ok
        mov ax,5
        ret
.ok:    movzx eax,ax
        movzx ecx,cx
        imul eax,ecx
        mov esi,eax
        movzx edx,dx
        imul eax,edx
        mov [t1],eax
        mov eax,esi
        movzx ebx,bx
        imul eax,ebx
        mov [t2],eax
        call put0
        mov eax,[t1]
        call put32
        call put0
        mov eax,[t2]
        call put32
        call put0
        mov eax,[t2]
        call put32
        mov cx,3
.f:     call put0
        mov eax,10000
        call put32
        loop .f
        call put0
        xor ax,ax
.r:     ret

nfs_fsinfo:
        call attr_hdr
        or ax,ax
        jnz .r
        mov si,fsinfo_tab
        mov cx,fsinfo_n
.l:     lodsd
        call put32
        loop .l
        xor ax,ax
.r:     ret

nfs_pathconf:
        call attr_hdr
        or ax,ax
        jnz .r
        mov si,pathconf_tab
        mov cx,6
.l:     lodsd
        call put32
        loop .l
        xor ax,ax
.r:     ret

nfs_commit:
        mov bx,fh1
        call get_fh
        or ax,ax
        jnz .r
        call put0
        call put0
        call put0
        call put0
        xor ax,ax
.r:     ret

; Handle lesen, Pfad bilden, post_op_attr ausgeben
attr_hdr:
        mov bx,fh1
        call get_fh
        or ax,ax
        jnz .r
        call fh_path
        call get_attr
        jc .e
        mov eax,1
        call put32
        call put_fattr
        xor ax,ax
        ret
.e:     call dos_err
.r:     ret

parse_sattr:
        mov byte [s_sizeset],0
        mov byte [s_mtset],0
        call get32
        or eax,eax
        jz .1
        call get32
.1:     call get32
        or eax,eax
        jz .2
        call get32
.2:     call get32
        or eax,eax
        jz .3
        call get32
.3:     call get32
        or eax,eax
        jz .4
        mov byte [s_sizeset],1
        call get32
        call get32
        mov [s_size],eax
.4:     call get32
        cmp eax,2
        jne .5
        call get32
        call get32
.5:     call get32
        cmp eax,2
        jne .6
        call get32
        mov [s_mtime],eax
        mov byte [s_mtset],1
        call get32
.6:     ret

; ------------------------------- Handles und Pfade -------------------
; BX = Zielpuffer -> AX = 0 oder NFS-Status
get_fh:
        call get32
        cmp eax,FHLEN
        jne .bad
        lea ax,[si+FHLEN]
        cmp ax,bp
        ja .garb
        push di
        push cx
        mov di,bx
        mov cx,FHLEN
        rep movsb
        pop cx
        pop di
        cmp word [bx],'DS'
        jne .stale
        mov al,[bx+2]
        cmp al,[nshares]
        jae .stale
        xor ax,ax
        ret
.garb:  mov byte [argerr],1
.bad:   mov ax,10001
        ret
.stale: mov ax,70
        ret

; BX = Handle -> pathbuf, cur_ro, cur_sidx
fh_path:
        push si
        push di
        movzx ax,byte [bx+2]
        mov [cur_sidx],al
        mov cx,SHREC
        mul cx
        add ax,share_tab
        mov si,ax
        mov al,[si+76]
        mov [cur_ro],al
        add si,10
        mov di,pathbuf
        call strcpy
        cmp byte [bx+3],0
        je .d
        cmp byte [di-1],'\'
        je .n
        mov al,'\'
        stosb
.n:     lea si,[bx+3]
        call strcpy
.d:     pop di
        pop si
        ret

; BX = Eltern-Handle, DX = Ziel, namebuf -> AX
fh_child:
        push si
        push di
        push cx
        mov si,bx
        mov di,dx
        mov cx,FHLEN
        rep movsb
        mov bx,dx
        cmp word [namebuf],'.'
        je .ok
        cmp word [namebuf],'..'
        jne .add
        cmp byte [namebuf+2],0
        jne .add
        lea si,[bx+3]
        mov di,si
.f:     lodsb
        or al,al
        jz .cut
        cmp al,'\'
        jne .f
        mov di,si
        dec di
        jmp .f
.cut:   mov byte [di],0
        jmp .ok
.add:   lea si,[bx+3]
        xor cx,cx
.l1:    cmp byte [si],0
        je .l1e
        inc si
        inc cx
        jmp .l1
.l1e:   push si
        mov si,namebuf
        xor ax,ax
.l2:    cmp byte [si],0
        je .l2e
        inc si
        inc ax
        jmp .l2
.l2e:   pop si
        add cx,ax
        or ax,ax
        jz .long0
        cmp byte [bx+3],0
        je .nos
        inc cx
.nos:   cmp cx,FHLEN-4
        ja .long0
        mov di,si
        cmp byte [bx+3],0
        je .cp
        mov al,'\'
        stosb
.cp:    mov si,namebuf
        call strcpy
.ok:    lea di,[bx+3]
        mov cx,FHLEN-3
.z:     cmp byte [di],0
        je .zz
        inc di
        loop .z
        jmp .done
.zz:    xor al,al
        rep stosb
.done:  xor ax,ax
        pop cx
        pop di
        pop si
        ret
.long0: mov ax,63
        pop cx
        pop di
        pop si
        ret

; pathbuf -> a_* , CF bei Fehler (AX = DOS-Fehler)
get_attr:
        push si
        push di
        push bx
        push cx
        push dx
        mov si,pathbuf
        call hash
        mov [a_fileid],eax
        cmp byte [pathbuf+3],0
        jne .ff
        cmp byte [pathbuf+1],':'
        jne .ff
        mov byte [a_type],2
        mov dword [a_size],0
        mov word [a_date],0021h
        mov word [a_time],0
        mov byte [a_dattr],10h
        clc
        jmp .ret
.ff:    mov dx,pathbuf
        mov cx,37h
        mov ah,4Eh
        int 21h
        jc .ret
        call dta_to_attr
        clc
.ret:   pop dx
        pop cx
        pop bx
        pop di
        pop si
        ret

dta_to_attr:
        mov al,[dta+15h]
        mov [a_dattr],al
        mov byte [a_type],1
        test al,10h
        jz .f
        mov byte [a_type],2
.f:     mov ax,[dta+16h]
        mov [a_time],ax
        mov ax,[dta+18h]
        mov [a_date],ax
        mov eax,[dta+1Ah]
        cmp byte [a_type],2
        jne .s
        xor eax,eax
.s:     mov [a_size],eax
        ret

post_attr:
        call get_attr
        jc .no
        mov eax,1
        call put32
        jmp put_fattr
.no:    jmp put0

put_fattr:
        movzx eax,byte [a_type]
        call put32
        cmp byte [a_type],2
        jne .file
        mov eax,1FFh            ; 0777
        cmp byte [cur_ro],0
        je .m
        mov eax,16Dh            ; 0555
        jmp .m
.file:  mov eax,124h            ; 0444
        cmp byte [cur_ro],0
        jne .m
        test byte [a_dattr],1
        jnz .m
        mov eax,1B6h            ; 0666
.m:     call put32
        mov eax,1
        call put32
        call put0
        call put0
        call put0
        mov eax,[a_size]
        call put32
        call put0
        mov eax,[a_size]
        call put32
        call put0
        call put0
        call put0
        movzx eax,byte [cur_sidx]
        inc eax
        call put32
        call put0
        mov eax,[a_fileid]
        call put32
        cmp byte [a_type],2     ; Ordner: DOS aendert das Ordnerdatum nie,
        jne .ft                 ; daher aktuelle Zeit melden -> Windows
        call dos_now            ; liest den Ordnerinhalt jedes Mal neu
        jmp .fu
.ft:    mov ax,[a_date]
        mov dx,[a_time]
.fu:    call dos2unix
        mov [t4],eax
        mov cx,3
.t:     mov eax,[t4]
        call put32
        call put0
        loop .t
        ret

; aktuelle DOS-Zeit -> AX = Datum, DX = Zeit
dos_now:
        push bx
        push cx
        mov ah,2Ah
        int 21h
        sub cx,1980
        shl cx,9
        movzx bx,dh
        shl bx,5
        or cx,bx
        movzx bx,dl
        or cx,bx
        push cx
        mov ah,2Ch
        int 21h
        movzx ax,ch
        shl ax,11
        movzx bx,cl
        shl bx,5
        or ax,bx
        movzx bx,dh
        shr bx,1
        or ax,bx
        mov dx,ax
        pop ax
        pop cx
        pop bx
        ret

; BX = Handle -> post_op... opaque
put_fh:
        mov eax,FHLEN
        call put32
        push si
        push cx
        mov si,bx
        mov cx,FHLEN
        rep movsb
        pop cx
        pop si
        ret

; Name lesen und auf 8.3 pruefen -> namebuf, AX
; Name lesen -> AX Status, nm_kind:
;   0 = gueltiger 8.3-Name in Kleinbuchstaben (keine Zuordnung noetig)
;   1 = gueltiger 8.3-Name mit Grossbuchstaben (Zuordnung erhaelt Schreibweise)
;   2 = langer Name (Kurzname ueber DOSHARE.LFN)
; namebuf = Kurzname (bei 0/1), leer bei 2
get_name:
        call get_string
        cmp byte [argerr],0
        jne .inv
        cmp byte [strlong],0
        jne .long
        mov byte [nm_kind],0
        mov bx,strbuf
        cmp byte [bx],0
        je .inv
        cmp word [bx],'.'
        je .copy
        cmp word [bx],'..'
        jne .ill
        cmp byte [bx+2],0
        je .copy
.ill:   mov al,[bx]             ; Zeichen, die nie erlaubt sind
        or al,al
        jz .scan0
        cmp al,20h
        jb .inv
        push si
        push cx
        mov si,lfnbad
        mov cx,lfnbad_n
.il2:   cmp al,[si]
        je .ilb
        inc si
        loop .il2
        pop cx
        pop si
        inc bx
        jmp .ill
.ilb:   pop cx
        pop si
        jmp .inv
.scan0: mov bx,strbuf
        xor cx,cx
        xor dx,dx
.l:     mov al,[bx]
        or al,al
        jz .end
        cmp al,'.'
        jne .c
        or dl,dl
        jnz .lng
        mov dl,1
        jmp .n
.c:     cmp al,' '
        jbe .lng
        cmp al,7Fh
        jae .lng
        call bad_char
        jc .lng
        cmp al,'A'
        jb .u
        cmp al,'Z'
        ja .u
        mov dh,1
.u:     or dl,dl
        jnz .e
        inc cl
        cmp cl,8
        ja .lng
        jmp .n
.e:     inc ch
        cmp ch,3
        ja .lng
.n:     inc bx
        jmp .l
.end:   or cl,cl
        jz .lng
        or dl,dl
        jz .ok83
        or ch,ch
        jz .lng                 ; "NAME." -> lang
.ok83:  push si
        push di
        mov si,strbuf
        mov di,namebuf
.cu:    lodsb
        call up_al
        stosb
        or al,al
        jnz .cu
        pop di
        pop si
        call dev_name
        jc .acc
        mov [nm_kind],dh
        xor ax,ax
        ret
.lng:   mov byte [nm_kind],2
        mov byte [namebuf],0
        xor ax,ax
        ret
.copy:  push si
        push di
        mov si,strbuf
        mov di,namebuf
        call strcpy
        pop di
        pop si
        xor ax,ax
        ret
.long:  mov ax,63
        ret
.inv:   mov ax,22
        ret
.acc:   mov ax,13
        ret

bad_char:
        push si
        push cx
        mov si,badchars
        mov cx,badchars_n
.l:     cmp al,[si]
        je .bad
        inc si
        loop .l
        pop cx
        pop si
        clc
        ret
.bad:   pop cx
        pop si
        stc
        ret

; namebuf: reservierte Geraetenamen (CON, NUL, COM1 ...) ablehnen
dev_name:
        push si
        push di
        mov si,devnames
.l:     cmp byte [si],0
        je .no
        mov di,namebuf
.c:     mov al,[si]
        or al,al
        jz .endn
        cmp al,[di]
        jne .skip
        inc si
        inc di
        jmp .c
.endn:  mov al,[di]
        or al,al
        jz .yes
        cmp al,'.'
        je .yes
        inc si
        jmp .l
.skip:  lodsb
        or al,al
        jnz .skip
        jmp .l
.yes:   pop di
        pop si
        stc
        ret
.no:    pop di
        pop si
        clc
        ret

; XDR-String -> strbuf (max 255 Zeichen), strlong
get_string:
        mov byte [strlong],0
        mov byte [strbuf],0
        call get32
        cmp eax,1500
        ja .garb
        cmp ax,255
        jbe .k
        mov byte [strlong],1
.k:     mov cx,ax
        mov bx,ax
        add bx,3
        and bl,0FCh
        add bx,si
        cmp bx,bp
        ja .garb
        cmp cx,255
        jbe .cp
        mov cx,255
.cp:    push di
        mov di,strbuf
        rep movsb
        mov byte [di],0
        pop di
        mov si,bx
        ret
.garb:  mov byte [argerr],1
        ret

; ------------------------------- Lange Dateinamen --------------------
; Pro Ordner eine Textdatei DOSHARE.LFN mit Zeilen "KURZNAME.EXT|Langer Name"

; BX = Handle -> dirpath (und pathbuf)
set_dir:
        call fh_path
        push si
        push di
        mov si,pathbuf
        mov di,dirpath
        call strcpy
        pop di
        pop si
        ret

; BX = Ordner-Handle; nach get_name -> namebuf, AX = 0 oder 2 (NOENT)
resolve_existing:
        call set_dir
        cmp byte [nm_kind],2
        jne .ok
        call lfn_find_long
        jc .ne
.ok:    xor ax,ax
        ret
.ne:    mov ax,2
        ret

; BX = Ordner-Handle; Name fuer neues Objekt -> namebuf, need_map
resolve_new:
        call set_dir
        mov byte [need_map],0
        cmp byte [nm_kind],0
        je .ok
        cmp byte [nm_kind],1
        je .k1
        call lfn_find_long
        jnc .ok
        call gen_short
        jc .full
.k1:    mov byte [need_map],1
.ok:    xor ax,ax
        ret
.full:  mov ax,17
        ret

; SI = Dateiname, DI = Ziel -> dirpath\Dateiname
mk_dfile:
        push si
        mov si,dirpath
        call strcpy
        pop si
        cmp byte [di-1],'\'
        je .n
        mov al,'\'
        stosb
.n:     jmp strcpy

map_open:
        mov di,mappath
        mov si,s_lfn
        call mk_dfile
        mov dx,mappath
        mov ax,3D00h
        int 21h
        jc .r
        mov [mh],ax
        mov word [mpos],0
        mov word [mlen],0
        clc
.r:     ret

map_close:
        mov bx,[mh]
        mov ah,3Eh
        int 21h
        ret

map_getc:
        mov bx,[mpos]
        cmp bx,[mlen]
        jb .have
        push cx
        push dx
        mov bx,[mh]
        mov dx,mapblk
        mov cx,512
        mov ah,3Fh
        int 21h
        pop dx
        pop cx
        jc .eof
        or ax,ax
        jz .eof
        mov [mlen],ax
        xor bx,bx
.have:  mov al,[mapblk+bx]
        inc bx
        mov [mpos],bx
        clc
        ret
.eof:   stc
        ret

; naechste Zeile -> linebuf, CF am Dateiende
map_getline:
        mov di,linebuf
        xor cx,cx
        xor dl,dl
.l:     call map_getc
        jc .eof
        mov dl,1
        cmp al,10
        je .end
        cmp al,13
        je .l
        cmp cx,290
        jae .l
        stosb
        inc cx
        jmp .l
.eof:   or dl,dl
        jz .none
.end:   mov byte [di],0
        clc
        ret
.none:  stc
        ret

; linebuf am '|' trennen -> SI = langer Name, CF wenn ungueltig
line_split:
        mov si,linebuf
.l:     lodsb
        or al,al
        jz .bad
        cmp al,'|'
        jne .l
        mov byte [si-1],0
        clc
        ret
.bad:   stc
        ret

; strbuf (lang) im dirpath suchen -> namebuf, CF wenn nicht gefunden
lfn_find_long:
        pusha
        call map_open
        jc .nf
.l:     call map_getline
        jc .nfc
        call line_split
        jc .l
        mov di,strbuf
        call stricmp
        jne .l
        call map_close
        mov si,linebuf
        mov di,namebuf
        mov cx,12
        call strncpy
        popa
        clc
        ret
.nfc:   call map_close
.nf:    popa
        stc
        ret

; SI = Kurzname -> longbuf, CF wenn keine Zuordnung
lfn_find_short:
        pusha
        mov [fs_ptr],si
        call map_open
        jc .nf
.l:     call map_getline
        jc .nfc
        call line_split
        jc .l
        push si
        mov si,linebuf
        mov di,[fs_ptr]
        call stricmp
        pop si
        jne .l
        mov di,longbuf
        mov cx,255
        call strncpy
        call map_close
        popa
        clc
        ret
.nfc:   call map_close
.nf:    popa
        stc
        ret

; wie lfn_find_short, aber DOSHARE.LFN ist schon offen (mh): nur zurueckspulen
lfn_scan_short:
        pusha
        mov [fs_ptr],si
        mov bx,[mh]
        xor cx,cx
        xor dx,dx
        mov ax,4200h
        int 21h
        mov word [mpos],0
        mov word [mlen],0
.l:     call map_getline
        jc .nf
        call line_split
        jc .l
        push si
        mov si,linebuf
        mov di,[fs_ptr]
        call stricmp
        pop si
        jne .l
        mov di,longbuf
        mov cx,255
        call strncpy
        popa
        clc
        ret
.nf:    popa
        stc
        ret

rd_closemap:
        cmp byte [rd_map],0
        je .r
        pusha
        call map_close
        popa
        mov byte [rd_map],0
.r:     ret

; Zeile "namebuf|strbuf" an DOSHARE.LFN im dirpath anhaengen
lfn_add:
        pusha
        mov di,mappath
        mov si,s_lfn
        call mk_dfile
        mov dx,mappath
        mov ax,3D01h
        int 21h
        jnc .op
        mov dx,mappath
        xor cx,cx
        mov ah,3Ch
        int 21h
        jc .r
.op:    mov bx,ax
        xor cx,cx
        xor dx,dx
        mov ax,4202h
        int 21h
        mov di,linebuf
        mov si,namebuf
        call strcpy
        mov al,'|'
        stosb
        mov si,strbuf
        call strcpy
        mov ax,0A0Dh
        stosw
        mov cx,di
        sub cx,linebuf
        mov dx,linebuf
        mov ah,40h
        int 21h
        mov ah,3Eh
        int 21h
.r:     popa
        ret

; SI = Kurzname: Zuordnung aus DOSHARE.LFN im dirpath entfernen
lfn_del:
        pusha
        mov di,delshort
        mov cx,12
        call strncpy
        call map_open
        jc .r
        mov di,tmppath
        mov si,s_tmp
        call mk_dfile
        mov dx,tmppath
        xor cx,cx
        mov ah,3Ch
        int 21h
        jc .cl
        mov [th],ax
        mov byte [delfound],0
.l:     call map_getline
        jc .done
        mov si,linebuf
.f:     lodsb
        or al,al
        jz .keep
        cmp al,'|'
        jne .f
        mov byte [si-1],0
        push si
        mov si,linebuf
        mov di,delshort
        call stricmp
        pop si
        mov byte [si-1],'|'
        jne .keep
        mov byte [delfound],1
        jmp .l
.keep:  mov di,linebuf
        xor cx,cx
.k:     cmp byte [di],0
        je .ke
        inc di
        inc cx
        jmp .k
.ke:    mov word [di],0A0Dh
        add cx,2
        mov bx,[th]
        mov dx,linebuf
        mov ah,40h
        int 21h
        jmp .l
.done:  mov bx,[th]
        mov ah,3Eh
        int 21h
        call map_close
        cmp byte [delfound],0
        je .deltmp
        mov dx,mappath
        mov ah,41h
        int 21h
        push cs
        pop es
        mov dx,tmppath
        mov di,mappath
        mov ah,56h
        int 21h
        jmp .r
.deltmp:
        mov dx,tmppath
        mov ah,41h
        int 21h
        jmp .r
.cl:    call map_close
.r:     popa
        ret

; Kurznamen NAME~N.EXT aus strbuf erzeugen -> namebuf, CF wenn keiner frei
gen_short:
        pusha
        mov si,strbuf
        xor bx,bx
        mov di,si
.f:     mov al,[di]
        or al,al
        jz .fe
        cmp al,'.'
        jne .fn
        cmp di,strbuf
        je .fn
        mov bx,di
.fn:    inc di
        jmp .f
.fe:    mov [ext_ptr],bx
        mov di,gbase
        mov cx,6
.b:     or bx,bx
        jz .b1
        cmp si,bx
        jae .bd
.b1:    lodsb
        or al,al
        jz .bd
        cmp al,' '
        je .b
        cmp al,'.'
        je .b
        call conv_char
        jcxz .bd
        stosb
        dec cx
        jmp .b
.bd:    cmp di,gbase
        jne .bz
        mov al,'_'
        stosb
.bz:    mov byte [di],0
        mov di,gext
        mov cx,3
        mov si,[ext_ptr]
        or si,si
        jz .ed
        inc si
.e:     lodsb
        or al,al
        jz .ed
        cmp al,' '
        je .e
        cmp al,'.'
        je .e
        call conv_char
        jcxz .ed
        stosb
        dec cx
        jmp .e
.ed:    mov byte [di],0
        mov word [gnum],1
.try:   mov di,namebuf
        mov si,gbase
        mov cx,6
        cmp word [gnum],10
        jb .t1
        mov cx,5
.t1:    lodsb
        or al,al
        jz .t2
        stosb
        loop .t1
.t2:    mov al,'~'
        stosb
        mov ax,[gnum]
        cmp ax,10
        jb .one
        mov bl,10
        div bl
        add ax,3030h
        stosw
        jmp .t3
.one:   add al,'0'
        stosb
.t3:    mov byte [di],0
        cmp byte [gext],0
        je .t5
        mov al,'.'
        stosb
        mov si,gext
        call strcpy
.t5:    mov di,cpath
        mov si,namebuf
        call mk_dfile
        mov dx,cpath
        mov cx,37h
        mov ah,4Eh
        int 21h
        jc .free
        inc word [gnum]
        cmp word [gnum],100
        jb .try
        popa
        stc
        ret
.free:  popa
        clc
        ret

conv_char:
        cmp al,'a'
        jb .c
        cmp al,'z'
        ja .c
        sub al,20h
        ret
.c:     cmp al,' '
        jbe .u
        cmp al,7Fh
        jae .u
        call bad_char
        jc .u
        ret
.u:     mov al,'_'
        ret

up_al:  cmp al,'a'
        jb .r
        cmp al,'z'
        ja .r
        sub al,20h
.r:     ret

; SI, DI vergleichen ohne Gross-/Kleinschreibung -> ZF=1 wenn gleich
stricmp:
        push si
        push di
        push ax
.l:     mov al,[si]
        call up_al
        mov ah,al
        mov al,[di]
        call up_al
        cmp al,ah
        jne .x
        or al,al
        jz .x
        inc si
        inc di
        jmp .l
.x:     pop ax
        pop di
        pop si
        ret

; SI -> DI, max CX Zeichen, immer ASCIIZ
strncpy:
.l:     lodsb
        or al,al
        jz .e
        jcxz .l
        stosb
        dec cx
        jmp .l
.e:     mov byte [di],0
        ret


get32:
        push bx
        lea bx,[si+4]
        cmp bx,bp
        ja .err
        pop bx
        lodsd
        BSW
        ret
.err:   pop bx
        mov byte [argerr],1
        xor eax,eax
        ret

put32:  BSW
        stosd
        ret

put0:   push eax
        xor eax,eax
        stosd
        pop eax
        ret

; SI = ASCIIZ -> XDR-String
put_str:
        push si
        xor cx,cx
.l:     cmp byte [si],0
        je .e
        inc si
        inc cx
        jmp .l
.e:     pop si
        movzx eax,cx
        call put32
        push cx
        rep movsb
        pop cx
        neg cx
        and cx,3
        xor al,al
        rep stosb
        ret

put_name_lc:
        push si
        xor cx,cx
.l:     cmp byte [si],0
        je .e
        inc si
        inc cx
        jmp .l
.e:     pop si
        movzx eax,cx
        call put32
        push cx
        jcxz .p
.c:     lodsb
        cmp al,'A'
        jb .s
        cmp al,'Z'
        ja .s
        or al,20h
.s:     stosb
        loop .c
.p:     pop cx
        neg cx
        and cx,3
        xor al,al
        rep stosb
        ret

strcpy: lodsb
        stosb
        or al,al
        jnz strcpy
        dec di
        ret

upcase_str:
        push si
.l:     mov al,[si]
        or al,al
        jz .e
        cmp al,'a'
        jb .n
        cmp al,'z'
        ja .n
        sub al,20h
        mov [si],al
.n:     inc si
        jmp .l
.e:     pop si
        ret

; SI = ASCIIZ -> EAX (FNV-1a)
hash:
        push ebx
        push edx
        mov eax,2166136261
        mov ebx,16777619
.l:     mov dl,[si]
        or dl,dl
        jz .e
        inc si
        xor al,dl
        imul eax,ebx
        jmp .l
.e:     pop edx
        pop ebx
        ret

; AX = DOS-Datum, DX = DOS-Zeit -> EAX Unix-Sekunden
dos2unix:
        push ebx
        push ecx
        push edx
        push esi
        mov [t_dt],dx
        or ax,ax
        jnz .ok
        mov ax,0021h
.ok:    movzx ebx,ax
        mov ecx,ebx
        shr ecx,9
        add ecx,1980
        mov esi,ebx
        shr esi,5
        and esi,15
        and ebx,31
        jnz .d
        inc ebx
.d:     cmp esi,1
        jae .m1
        mov esi,1
.m1:    cmp esi,12
        jbe .m2
        mov esi,12
.m2:    mov eax,ecx
        sub eax,1970
        imul eax,eax,365
        mov edx,ecx
        sub edx,1969
        shr edx,2
        add eax,edx
        movzx edx,word [esi*2+cumdays-2]
        add eax,edx
        cmp esi,2
        jbe .nl
        test ecx,3
        jnz .nl
        inc eax
.nl:    add eax,ebx
        dec eax
        imul eax,eax,86400
        movzx edx,word [t_dt]
        mov ebx,edx
        shr ebx,11
        imul ebx,ebx,3600
        add eax,ebx
        mov ebx,edx
        shr ebx,5
        and ebx,63
        imul ebx,ebx,60
        add eax,ebx
        and edx,31
        shl edx,1
        add eax,edx
        sub eax,[tz_sec]
        pop esi
        pop edx
        pop ecx
        pop ebx
        ret

dos_err:
        cmp ax,2
        je .noent
        cmp ax,3
        je .noent
        cmp ax,12h
        je .noent
        cmp ax,5
        je .acc
        cmp ax,10h
        je .acc
        cmp ax,13h
        je .rofs
        cmp ax,50h
        je .exist
        mov ax,5
        ret
.noent: mov ax,2
        ret
.acc:   mov ax,13
        ret
.rofs:  mov ax,30
        ret
.exist: mov ax,17
        ret

cksum:
        push bx
        xor bx,bx
        call cksum_add
        mov ax,bx
        not ax
        pop bx
        ret

; BX += Summe ueber DS:SI, CX Bytes (Einerkomplement)
cksum_add:
.l:     cmp cx,1
        jbe .tail
        lodsw
        add bx,ax
        adc bx,0
        sub cx,2
        jmp .l
.tail:  jcxz .done
        lodsb
        xor ah,ah
        add bx,ax
        adc bx,0
.done:  ret

get_tick:
        push es
        xor ax,ax
        mov es,ax
        mov ax,[es:46Ch]
        pop es
        ret

parse_cmdline:
        mov si,81h
        movzx cx,byte [80h]
.u:     jcxz .ue                ; /U suchen
        lodsb
        dec cx
        cmp al,'/'
        jne .u
        jcxz .ue
        mov al,[si]
        or al,20h
        cmp al,'u'
        jne .u
        mov byte [cmd_unload],1
.ue:    mov si,81h
        movzx cx,byte [80h]
.l:     jcxz .done
        lodsb
        dec cx
        cmp al,'='
        jne .l
        xor bl,bl
.h:     jcxz .set
        lodsb
        dec cx
        or al,20h
        cmp al,'x'
        je .h
        sub al,'0'
        cmp al,9
        jbe .dig
        sub al,'a'-'0'-10
        cmp al,10
        jb .set
        cmp al,15
        ja .set
.dig:   shl bl,4
        or bl,al
        jmp .h
.set:   mov [cmd_int],bl
.done:  ret

; ------------------------------- SHARES.TXT --------------------------
load_shares:
        ; Programmpfad aus dem Environment holen
        mov di,cfgpath
        mov es,[2Ch]
        xor si,si
.f:     cmp word [es:si],0
        je .fe
        inc si
        cmp si,7FF0h
        jb .f
        jmp .def
.fe:    add si,4
        mov bx,di
.cp:    mov al,[es:si]
        mov [di],al
        inc si
        inc di
        cmp al,'\'
        jne .nb
        mov bx,di
.nb:    or al,al
        jnz .cp
        mov di,bx
.def:   push cs
        pop es
        mov si,s_shares
        call strcpy
        mov dx,cfgpath
        mov ax,3D00h
        int 21h
        jnc .open
        mov dx,msg_nocfg
        call puts
        mov si,cfgpath
        call print_asciiz
        call crlf
        stc
        ret
.open:  mov bx,ax
        mov dx,filebuf
        mov cx,4000
        mov ah,3Fh
        int 21h
        jnc .rd
        xor ax,ax
.rd:    mov si,filebuf
        add si,ax
        mov byte [si],0
        mov ah,3Eh
        int 21h

        mov si,filebuf
        mov byte [nshares],0
.line:  call skip_ws
        mov al,[si]
        or al,al
        jz .done
        cmp al,13
        je .eol1
        cmp al,10
        je .eol1
        cmp al,';'
        je .com
        cmp al,'#'
        je .com
        cmp byte [nshares],MAXSH
        jae .done
        movzx ax,byte [nshares]
        mov cx,SHREC
        mul cx
        add ax,share_tab
        mov bx,ax
        mov di,bx
        mov cx,8
        call get_token
        call skip_ws
        push si
        mov si,bx
        mov di,kw_allow
        call stricmp
        pop si
        je .kallow
        push si
        mov si,bx
        mov di,kw_tz
        call stricmp
        pop si
        je .ktz
        lea di,[bx+10]
        mov cx,64
        call get_token
        call skip_ws
        mov byte [bx+76],1
        mov ax,[si]
        or ax,2020h
        cmp ax,'rw'
        jne .ro
        mov byte [bx+76],0
.ro:    call skip_eol
        cmp byte [bx],0
        je .line
        cmp byte [bx+10],0
        je .line
        call norm_path
        inc byte [nshares]
        jmp .line
.eol1:  inc si
        jmp .line
.com:   call skip_eol
        jmp .line
.kallow:
        cmp byte [n_allow],4
        jae .com
        call parse_ip
        jc .com
        mov edx,eax
        mov cl,32
        cmp byte [si],'/'
        jne .bits
        inc si
        call parse_num
        jc .com
        cmp ax,32
        ja .com
        mov cl,al
.bits:  xor eax,eax
        or cl,cl
        jz .msk
        mov eax,0FFFFFFFFh
        neg cl
        add cl,32
        shl eax,cl
        xchg al,ah
        rol eax,16
        xchg al,ah
.msk:   movzx bx,byte [n_allow]
        shl bx,2
        mov [allow_mask+bx],eax
        and eax,edx
        mov [allow_net+bx],eax
        inc byte [n_allow]
        jmp .com
.ktz:   xor dl,dl
        cmp byte [si],'+'
        je .tzp
        cmp byte [si],'-'
        jne .tzn
        mov dl,1
.tzp:   inc si
.tzn:   call parse_num
        jc .com
        movzx eax,ax
        imul eax,eax,3600
        or dl,dl
        jz .tzs
        neg eax
.tzs:   mov [tz_sec],eax
        jmp .com
.done:  cmp byte [nshares],0
        jne .list
        mov dx,msg_noshare
        call puts
        stc
        ret
.list:  mov dx,msg_shares
        call puts
        xor cx,cx
.pl:    cmp cl,[nshares]
        jae .pe
        push cx
        mov ax,SHREC
        mul cl
        add ax,share_tab
        mov bx,ax
        mov dx,msg_ind
        call puts
        mov si,bx
        call print_asciiz
        mov dx,msg_eq
        call puts
        lea si,[bx+10]
        call print_asciiz
        mov dx,msg_rw
        cmp byte [bx+76],0
        je .p1
        mov dx,msg_ro
.p1:    call puts
        pop cx
        inc cx
        jmp .pl
.pe:    clc
        ret

skip_ws:
.l:     mov al,[si]
        cmp al,' '
        je .n
        cmp al,9
        jne .e
.n:     inc si
        jmp .l
.e:     ret

skip_eol:
.l:     mov al,[si]
        or al,al
        jz .e
        inc si
        cmp al,10
        jne .l
.e:     ret

; DI = Ziel, CX = max -> Token gross, ASCIIZ
get_token:
.l:     mov al,[si]
        cmp al,' '
        jbe .e
        inc si
        jcxz .l
        cmp al,'a'
        jb .s
        cmp al,'z'
        ja .s
        sub al,20h
.s:     mov [di],al
        inc di
        dec cx
        jmp .l
.e:     mov byte [di],0
        ret

; BX = Share-Eintrag: Pfad normalisieren
norm_path:
        lea si,[bx+10]
        xor cx,cx
.l:     cmp byte [si],0
        je .e
        inc si
        inc cx
        jmp .l
.e:     cmp cx,2
        jne .t
        cmp byte [bx+11],':'
        jne .r
        mov word [si],005Ch     ; "\",0
        ret
.t:     cmp cx,3
        jbe .r
        cmp byte [si-1],'\'
        jne .r
        mov byte [si-1],0
.r:     ret

; ------------------------------- Ausgabe -----------------------------
puts:   cmp byte [cs:quiet],0
        jne .r
        push ax
        mov ah,9
        int 21h
        pop ax
.r:     ret

putc:   cmp byte [cs:quiet],0
        jne putc_r
        push ax
        mov ah,2
        int 21h
        pop ax
putc_r: ret

crlf:   push dx
        mov dx,msg_crlf
        call puts
        pop dx
        ret

print_asciiz:
        push ax
        push dx
.l:     lodsb
        or al,al
        jz .e
        mov dl,al
        call putc
        jmp .l
.e:     pop dx
        pop ax
        ret

print_hex8:
        push ax
        push bx
        push dx
        mov bl,al
        shr al,4
        call .nib
        mov al,bl
        and al,0Fh
        call .nib
        pop dx
        pop bx
        pop ax
        ret
.nib:   add al,'0'
        cmp al,'9'
        jbe .o
        add al,7
.o:     mov dl,al
        jmp putc

print_dec32:
        pushad
        mov ebx,10
        xor cx,cx
.d:     xor edx,edx
        div ebx
        push dx
        inc cx
        test eax,eax
        jnz .d
.p:     pop dx
        add dl,'0'
        call putc
        loop .p
        popad
        ret

print_ip:
        push si
        push cx
        push eax
        push dx
        mov cx,4
.l:     movzx eax,byte [si]
        call print_dec32
        inc si
        dec cx
        jz .e
        mov dl,'.'
        call putc
        jmp .l
.e:     pop dx
        pop eax
        pop cx
        pop si
        ret

print_mac:
        push cx
        push dx
        mov cx,6
.l:     lodsb
        call print_hex8
        dec cx
        jz .e
        mov dl,':'
        call putc
        jmp .l
.e:     pop dx
        pop cx
        ret

; ------------------------------- Daten -------------------------------
nfs_tab dw nfs_null, nfs_getattr, nfs_setattr, nfs_lookup, nfs_access
        dw nfs_notsupp, nfs_read, nfs_write, nfs_create, nfs_mkdir
        dw nfs_notsupp, nfs_notsupp, nfs_remove, nfs_rmdir, nfs_rename
        dw nfs_notsupp, nfs_readdir, nfs_readdirplus, nfs_fsstat
        dw nfs_fsinfo, nfs_pathconf, nfs_commit
errwords db 0,0,2,1,1,1,1,2,2,2,2,2,2,2,4,3,1,1,1,1,1,2

fsinfo_tab dd RMAX, RMAX, 512, MAXDATA, MAXDATA, 512, MAXDATA
           dd 0, 0FFFFFFFFh, 2, 0, 8
fsinfo_n   equ ($-fsinfo_tab)/4
pathconf_tab dd 1, 255, 1, 1, 1, 1

cumdays dw 0,31,59,90,120,151,181,212,243,273,304,334
badchars db '"*+,/:;<=>?[\]|'
badchars_n equ $-badchars
devnames db 'CON',0,'PRN',0,'AUX',0,'NUL',0,'CLOCK$',0
         db 'COM1',0,'COM2',0,'COM3',0,'COM4',0,'LPT1',0,'LPT2',0,'LPT3',0,0

pd_sig     db 'PKT DRVR'
type_ip    db 08h,00h
type_arp   db 08h,06h
opt_host   db 12,5,'DOSPC'
opt_host_len equ $-opt_host
opt_params db 55,3,1,3,6
opt_params_len equ $-opt_params
s_shares   db 'SHARES.TXT',0
s_wild     db '*.*',0
s_lfn      db 'DOSHARE.LFN',0
s_tmp      db 'DOSHARE.TMP',0
lfnbad     db '/\\|:*?"<>'
lfnbad_n   equ $-lfnbad

msg_banner db 'DoShare 0.2 - NFSv3-Server (UDP) fuer DOS',13,10
           db 'Aufruf: DOSHARE [/I=60] | DOSHARE /U   (ESC bricht DHCP ab)',13,10,13,10,'$'
msg_nopd   db 'Kein Packet Driver gefunden. Bitte zuerst laden, z. B.:',13,10
           db '  3C90XPD.COM /I=0x60',13,10,'$'
msg_nocfg  db 'Freigabedatei nicht gefunden: $'
msg_noshare db 'Keine gueltigen Freigaben in SHARES.TXT.',13,10,'$'
msg_shares db 'Freigaben:',13,10,'$'
msg_ind    db '  /$'
msg_eq     db '  =  $'
msg_rw     db '  (lesen+schreiben)',13,10,'$'
msg_ro     db '  (nur lesen)',13,10,'$'
msg_pd     db 13,10,'Packet Driver auf INT $'
msg_h      db 'h gefunden.',13,10,'$'
msg_eacc   db 'Fehler bei access_type, Code $'
msg_emac   db 'Fehler beim Lesen der MAC, Code $'
msg_mac    db 'MAC-Adresse: $'
msg_disc   db 'DHCP: sende DISCOVER ...',13,10,'$'
msg_retry  db 'DHCP: keine Antwort, neuer Versuch ...',13,10,'$'
msg_ip     db 'IP-Adresse:  $'
msg_mask   db 13,10,'Netzmaske:   $'
msg_ready  db 13,10,13,10,'Server bereit (Portmapper 111, Mount 635, NFS 2049, UDP).',13,10,'$'
msg_mnt    db 'Mount: /$'
msg_umnt   db 'Unmount: $'
msg_from   db ' von $'
msg_xms    db 'XMS: 9 KB Puffer, Bloecke bis 8 KB (mount -o rsize=8,wsize=8)',13,10,'$'
msg_noxms  db 'Kein XMS: Lesen bis 8 KB, Schreiben max. 1 KB',13,10,'$'
msg_abort  db 'Abbruch.',13,10,'$'
msg_already db 'DoShare ist bereits geladen. Entladen mit DOSHARE /U',13,10,'$'
msg_notres db 'DoShare ist nicht geladen.',13,10,'$'
msg_nounl  db 'Kann nicht entladen: ein spaeter geladenes Programm nutzt dieselben Interrupts.',13,10,'$'
msg_unl    db 'DoShare entladen.',13,10,'$'
msg_tsr    db 'DoShare bleibt resident, Speicherbedarf $'
msg_bytes  db ' Bytes. Entladen mit DOSHARE /U',13,10,'$'
msg_crlf   db 13,10,'$'

cmd_int    db 0
cmd_unload db 0
renew_due  db 0
renewing   db 0
cur_renew  db 0
n_allow    db 0
s_mtset    db 0
kw_allow   db 'ALLOW',0
kw_tz      db 'TZ',0
align 4, db 0
renew_at   dd 0FFFFFFFFh
ticks      dd 0
tz_sec     dd 0
s_mtime    dd 0
ip_tmp     dd 0
allow_net  times 4 dd 0
allow_mask times 4 dd 0
have_xms   db 0
self_sent  db 0
dg_xms     db 0
quiet      db 0
busy       db 0
in13       db 0
unload_tab db 08h
           dw int08
           db 13h
           dw int13
           db 28h
           dw int28
           db 2Fh
           dw int2f
           db 0
have_ip    db 0
have_arp   db 0
have_vec   db 0
state      db 0
rx_w       db 0
rx_r       db 0
rx_cur     db 0
rx_rdy     times NSLOT db 0

section .bss
alignb 4
old23     resd 1
old24     resd 1
h_ip      resw 1
h_arp     resw 1
rx_ln     resw NSLOT
rx_len    resw 1
last_tick resw 1
ihl       resw 1
iptot     resw 1
txlen     resw 1
plen      resw 1
ip_id     resw 1
rpc_bx    resw 1
acc_pos   resw 1
st_pos    resw 1
cnt_pos   resw 1
r_cnt     resw 1
r_got     resw 1
w_len     resw 1
w_ptr     resw 1
rd_limit  resw 1
a_date    resw 1
a_time    resw 1
t_dt      resw 1
cur_type  resb 1
msgtype   resb 1
argerr    resb 1
strlong   resb 1
cur_ro    resb 1
cur_sidx  resb 1
nshares   resb 1
s_sizeset resb 1
rd_plus   resb 1
rd_cnt    resb 1
rd_eof    resb 1
a_type    resb 1
a_dattr   resb 1
          resb 3
mymac     resb 6
          resb 2
xid       resd 1
myip      resd 1
mymask    resd 1
offerip   resd 1
srvid     resd 1
t_srv     resd 1
t_mask    resd 1
t_gw      resd 1
t_lease   resd 1
rpc_xid   resd 1
rpc_prog  resd 1
rpc_vers  resd 1
rpc_proc  resd 1
t1        resd 1
t2        resd 1
t3        resd 1
t4        resd 1
r_off     resd 1
s_size    resd 1
rd_cookie resd 1
rd_max    resd 1
rd_n      resd 1
a_size    resd 1
a_fileid  resd 1
pseudo    resb 12
fh1       resb FHLEN
fh2       resb FHLEN
fh3       resb FHLEN
fh4       resb FHLEN
dta       resb 48
strbuf    resb 260
namebuf   resb 16
pathbuf   resb 136
path2     resb 136
cpath     resb 136
srchbuf   resb 136
share_tab resb MAXSH*SHREC
longbuf   resb 260
alignb 4
xm_len    resd 1                ; XMS-Move-Struktur (16 Bytes, zusammenhaengend)
xm_sh     resw 1
xm_so     resd 1
xm_dh     resw 1
xm_do     resd 1
xms_entry resd 1
fr_src    resd 1
xms_handle resw 1
fr_id     resw 1
fr_len    resw 1
fr_off    resw 1
fr_got    resw 1
fr_total  resw 1
dg_total  resw 1
dg_part   resw 1
dg_end    resw 1
w_part    resw 1
w_rest    resw 1
w_xoff    resw 1
r_n       resw 1
rf_fh     resw 1
rf_hdr    resw 1
rf_udplen resw 1
rf_left   resw 1
rf_sent   resw 1
fr_first  resb 1
fr_hdr    resb 35
linebuf   resb 300
mapblk    resb 512
mappath   resb 140
tmppath   resb 140
dirpath   resb 140
dirf      resb 140
dirt      resb 140
shortf    resb 16
shortt    resb 16
delshort  resb 16
gbase     resb 8
gext      resb 4
ext_ptr   resw 1
gnum      resw 1
mh        resw 1
th        resw 1
mpos      resw 1
mlen      resw 1
fs_ptr    resw 1
nm_kind   resb 1
need_map  resb 1
kindf     resb 1
kindt     resb 1
samedir   resb 1
delfound  resb 1
rd_map    resb 1
rd_long   resb 1
rxbuf     resb SLOTSZ
txbuf     resb SLOTSZ
slots     resb NSLOT*SLOTSZ
alignb 4
old08     resd 1
old13     resd 1
old28     resd 1
old2f     resd 1
indos     resd 1
save_dta  resd 1
old_ss    resw 1
old_sp    resw 1
save_psp  resw 1
resseg    resw 1
stack     resb 2048
stack_top:
res_end:
; ---- ab hier nur waehrend der Installation benutzt ----
cfgpath   resb 136
filebuf   resb 4002
