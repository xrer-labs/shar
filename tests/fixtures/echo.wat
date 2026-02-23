(module
  (import "wasi_snapshot_preview1" "fd_read" (func $fd_read (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_write" (func $fd_write (param i32 i32 i32 i32) (result i32)))
  (memory (export "memory") 1)
  (func $main (export "_start")
    (local $bytes_read i32)
    
    ;; Setup iovec for reading
    (i32.store (i32.const 0) (i32.const 8))
    (i32.store (i32.const 4) (i32.const 128))
    
    ;; Read from fd 0
    (call $fd_read
        (i32.const 0)
        (i32.const 0)
        (i32.const 1)
        (i32.const 136)
    )
    drop

    (local.set $bytes_read (i32.load (i32.const 136)))

    ;; Setup iovec for writing
    (i32.store (i32.const 4) (local.get $bytes_read))

    ;; Write to fd 1
    (call $fd_write
        (i32.const 1)
        (i32.const 0)
        (i32.const 1)
        (i32.const 140)
    )
    drop
  )
)
