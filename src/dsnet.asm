; =====================================================================
;  DSNET.COM  -  DoShare Phase 1: Netzwerktest
;  Copyright (C) 2026 struuunz
;  Dieses Programm ist freie Software: Sie koennen es unter den Bedingungen der
;  GNU General Public License Version 3 (oder spaeter) weitergeben und/oder
;  veraendern. Es wird OHNE JEDE GEWAEHRLEISTUNG bereitgestellt.
;  Siehe Datei LICENSE bzw. <https://www.gnu.org/licenses/>.
;  ---------------------------------------------------------------------
;  - sucht einen Packet Driver (INT 60h..80h oder /I=xx)
;  - meldet sich fuer IPv4 (0800h) und ARP (0806h) an
;  - holt per DHCP eine IP-Adresse (DISCOVER -> OFFER -> REQUEST -> ACK)
;  - beantwortet danach ARP-Anfragen und Pings (ICMP Echo)
;  - ESC beendet das Programm, Handles werden freigegeben
;
;  Bauen:  nasm -f bin -o DSNET.COM dsnet.asm
;  Ziel:   386+, MS-DOS/FreeDOS, Packet Driver (z. B. 3C90XPD.COM)
; =====================================================================
        cpu 386
        org 100h

RXMAX   equ 1514
TIMEOUT equ 73                  ; ~4 Sekunden in BIOS-Ticks (18,2/s)

section .text
start:
        cld
        mov dx,msg_banner
        call puts
        call parse_cmdline

        call find_pd
        jnc .found
        mov dx,msg_nopd
        call puts
        jmp exit_err
.found:
        mov [pd_vec],al
        push cs
        pop es
        mov dx,msg_pd
        call puts
        call print_hex8
        mov dx,msg_h
        call puts

        ; --- fuer IP und ARP anmelden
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

        ; --- MAC-Adresse holen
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

        ; --- Transaktions-ID aus Timer und MAC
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

; ------------------------------- Hauptschleife -----------------------
main_loop:
        cmp byte [rx_ready],1
        jne .nopkt
        call handle_packet
        mov byte [rx_ready],0
.nopkt:
        cmp byte [state],2
        je .kb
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
        mov dx,msg_bye
        call puts
        call release
        mov ax,4C00h
        int 21h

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

; ------------------------------- Packet Driver -----------------------
call_pd:
        db 0CDh                 ; INT xx (Vektor wird eingesetzt)
pd_vec: db 60h
        ret

; AL = Vektor -> CF=0 wenn "PKT DRVR" gefunden
check_vec:
        push ax
        mov ah,35h
        int 21h                 ; ES:BX = Vektor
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
.scan:  mov al,60h               ; zuerst der Standardbereich 60h..80h
.l:     call check_vec
        jnc .ok
        inc al
        cmp al,81h
        jb .l
        mov al,20h              ; dann alle anderen Vektoren 20h..FFh
.l2:    call check_vec          ; (3C90XPD liest /I=60 evtl. dezimal = 3Ch)
        jnc .ok
        inc al
        jnz .l2
        stc
.ok:    ret

; SI -> Ethertype (2 Bytes, Netzwerk-Reihenfolge), AX = Handle
reg_type:
        mov ax,0201h            ; access_type, Klasse 1 = Ethernet
        mov bx,0FFFFh
        xor dl,dl
        mov cx,2
        push cs
        pop es
        mov di,receiver
        jmp call_pd

; Empfangs-Upcall des Packet Drivers (FAR). Hier nur kopieren lassen!
receiver:
        or ax,ax
        jnz .second
        cmp byte [cs:rx_ready],0
        jne .drop
        cmp cx,RXMAX
        ja .drop
        push cs
        pop es
        mov di,rxbuf
        retf
.drop:  xor di,di
        mov es,di
        retf
.second:
        mov [cs:rx_len],cx
        mov byte [cs:rx_ready],1
        retf

; CX = Laenge, Daten in txbuf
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

; ------------------------------- DHCP senden -------------------------
; AL = Nachrichtentyp (1 = DISCOVER, 3 = REQUEST)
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
        rep stosb               ; Ziel: Broadcast
        mov si,mymac
        mov cx,6
        rep movsb
        mov word [txbuf+12],0008h
        ; IPv4
        mov byte [txbuf+14],45h
        mov word [txbuf+16],4801h        ; 328 Bytes
        mov byte [txbuf+22],64
        mov byte [txbuf+23],17
        mov dword [txbuf+30],0FFFFFFFFh
        mov si,txbuf+14
        mov cx,20
        call cksum
        mov [txbuf+24],ax
        ; UDP 68 -> 67
        mov word [txbuf+34],4400h
        mov word [txbuf+36],4300h
        mov word [txbuf+38],3401h        ; 308 Bytes, Checksumme 0
        ; BOOTP
        mov dword [txbuf+42],00060101h
        mov eax,[xid]
        mov [txbuf+46],eax
        mov word [txbuf+52],0080h        ; Broadcast-Flag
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

; ------------------------------- Empfang -----------------------------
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
        add bx,rxbuf+14          ; BX -> Transportheader
        mov al,[rxbuf+23]
        cmp al,1
        je do_icmp
        cmp al,17
        je do_udp
hp_ret: ret

; --- ARP-Anfrage beantworten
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

; --- Ping beantworten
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
        call send_tx
        mov dx,msg_ping
        call puts
        mov si,rxbuf+26
        call print_ip
        call crlf
        ret

; --- DHCP-Antwort auswerten
do_udp:
        cmp word [bx+2],4400h    ; Zielport 68
        jne hp_ret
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
        xchg al,ah
        rol eax,16
        xchg al,ah
        mov [t_lease],eax
.next:  add si,cx
        jmp .opt
.end:
        mov eax,[di+16]          ; yiaddr
        mov dl,[msgtype]
        cmp dl,6
        je .nak
        cmp byte [state],0
        jne .ack
        cmp dl,2
        jne hp_ret
        mov [offerip],eax
        mov eax,[t_srv]
        mov [srvid],eax
        mov dx,msg_offer
        call puts
        mov si,offerip
        call print_ip
        mov dx,msg_from
        call puts
        mov si,srvid
        call print_ip
        call crlf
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
        mov eax,[t_gw]
        mov [mygw],eax
        mov byte [state],2
        mov dx,msg_ip
        call puts
        mov si,myip
        call print_ip
        mov dx,msg_mask
        call puts
        mov si,mymask
        call print_ip
        mov dx,msg_gw
        call puts
        mov si,mygw
        call print_ip
        mov dx,msg_lease
        call puts
        mov eax,[t_lease]
        call print_dec32
        mov dx,msg_ready
        call puts
        ret
.nak:   mov dx,msg_nak
        call puts
        mov byte [state],0
        mov al,1
        jmp send_dhcp

; ------------------------------- Hilfsroutinen -----------------------
; Internet-Pruefsumme: DS:SI, CX Bytes -> AX
cksum:
        push bx
        xor bx,bx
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
.done:  mov ax,bx
        not ax
        pop bx
        ret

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
.l:     jcxz .done
        lodsb
        dec cx
        cmp al,'='
        jne .l
        xor bl,bl
.h:     jcxz .set
        lodsb
        dec cx
        or al,20h               ; Kleinbuchstaben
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

puts:   push ax
        mov ah,9
        int 21h
        pop ax
        ret

putc:   push ax
        mov ah,2
        int 21h
        pop ax
        ret

crlf:   push dx
        mov dx,msg_crlf
        call puts
        pop dx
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
pd_sig     db 'PKT DRVR'
type_ip    db 08h,00h
type_arp   db 08h,06h
opt_host   db 12,5,'DOSPC'
opt_host_len equ $-opt_host
opt_params db 55,3,1,3,6
opt_params_len equ $-opt_params

msg_banner db 'DoShare DSNET - Phase 1 Netzwerktest',13,10
           db 'Aufruf: DSNET [/I=60]   (ESC beendet)',13,10,13,10,'$'
msg_nopd   db 'Kein Packet Driver gefunden. Bitte zuerst laden, z. B.:',13,10
           db '  3C90XPD.COM /I=0x60',13,10,'$'
msg_pd     db 'Packet Driver auf INT $'
msg_h      db 'h gefunden.',13,10,'$'
msg_eacc   db 'Fehler bei access_type, Code $'
msg_emac   db 'Fehler beim Lesen der MAC, Code $'
msg_mac    db 'MAC-Adresse: $'
msg_disc   db 'DHCP: sende DISCOVER ...',13,10,'$'
msg_retry  db 'DHCP: keine Antwort, neuer Versuch ...',13,10,'$'
msg_offer  db 'DHCP: Angebot $'
msg_from   db ' von Server $'
msg_nak    db 'DHCP: NAK erhalten, starte neu.',13,10,'$'
msg_ip     db 13,10,'IP-Adresse:  $'
msg_mask   db 13,10,'Netzmaske:   $'
msg_gw     db 13,10,'Gateway:     $'
msg_lease  db 13,10,'Lease (s):   $'
msg_ready  db 13,10,13,10,'Bereit. Der Rechner antwortet jetzt auf Ping. ESC beendet.',13,10,'$'
msg_ping   db 'Ping beantwortet: $'
msg_bye    db 'Beende, gebe Packet-Driver-Handles frei.',13,10,'$'
msg_crlf   db 13,10,'$'

cmd_int    db 0
have_ip    db 0
have_arp   db 0
state      db 0                 ; 0=DISCOVER, 1=REQUEST, 2=gebunden
rx_ready   db 0

section .bss
h_ip      resw 1
h_arp     resw 1
rx_len    resw 1
last_tick resw 1
ihl       resw 1
iptot     resw 1
txlen     resw 1
cur_type  resb 1
msgtype   resb 1
mymac     resb 6
          resb 2
xid       resd 1
myip      resd 1
mymask    resd 1
mygw      resd 1
offerip   resd 1
srvid     resd 1
t_srv     resd 1
t_mask    resd 1
t_gw      resd 1
t_lease   resd 1
rxbuf     resb 1520
txbuf     resb 1520
