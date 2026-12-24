/* Rewrites a function between two calls; exits with the second result, 2. */
.text
.global _start, second_call, rewritten
_start:
    mov $10, %eax /* mprotect(page, 4096, PROT_READ | PROT_WRITE | PROT_EXEC) */
    lea rewritten(%rip), %rdi
    mov $4096, %esi
    mov $7, %edx
    syscall
    call rewritten
    movl $0x02b0c031, rewritten(%rip) /* xor %eax,%eax; mov $2,%al; ret */
    movw $0x90c3, rewritten+4(%rip)
second_call:
    call rewritten
    mov %eax, %edi
    mov $60, %eax
    syscall
    .balign 4096
rewritten:
    mov $1, %eax
    ret
    .balign 4096
.section .note.GNU-stack,"",@progbits
