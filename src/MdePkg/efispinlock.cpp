#include <efi.hpp>
 

extern "C" SPIN_LOCK* EFIAPI InitializeSpinLock(SPIN_LOCK  *SpinLock)
{
  ASSERT (SpinLock != NULL);
  *SpinLock = SPIN_LOCK_RELEASED;
  return SpinLock;
}

extern "C"
UINT32
EFIAPI
InternalSyncDecrement (
  IN      volatile UINT32  *Value
  )
{
  UINT32 Result;
  asm volatile (
    "mov    eax, -1       \n\t"
    "lock xadd %1, eax    \n\t"   // Intel: dst, src  → mem += eax, eax = old mem
    "dec    eax           \n\t"
    : "=&a" (Result),       // %0 — output en EAX
      "+m"  (*Value)        // %1 — memoria in/out
    :
    : "memory", "cc"
  );
  return Result;
}

extern "C" UINT32
EFIAPI
InterlockedDecrement (
  IN      volatile UINT32  *Value
  )
{
  ASSERT (Value != NULL);
  return InternalSyncDecrement (Value);
}


extern "C" UINT16
EFIAPI
InternalSyncCompareExchange16 (
  IN OUT volatile  UINT16  *Value,
  IN      UINT16           CompareValue,
  IN      UINT16           ExchangeValue
  )
{
  asm volatile (
    "lock cmpxchg %1, %2"
    : "+a" (CompareValue),      
      "+m" (*Value)             
    : "q"  (ExchangeValue)       
    : "memory", "cc"
  );
  return CompareValue;
}

extern "C" UINT16
EFIAPI
InterlockedCompareExchange16 (
  IN OUT  volatile UINT16  *Value,
  IN      UINT16           CompareValue,
  IN      UINT16           ExchangeValue
  )
{
  ASSERT (Value != NULL);
  return InternalSyncCompareExchange16 (Value, CompareValue, ExchangeValue);
}

extern "C"
UINT32
EFIAPI
InternalSyncCompareExchange32 (
  IN OUT volatile  UINT32  *Value,
  IN      UINT32           CompareValue,
  IN      UINT32           ExchangeValue
  )
{
  asm volatile (
    "lock                 \n\t"
    "cmpxchg     %1, %2   \n\t"
    : "+a" (CompareValue),      // %0
      "+m" (*Value)             // %1
    : "q"  (ExchangeValue)      // %2
    : "memory",
      "cc"
  );
  return CompareValue;
}


extern "C"
UINT32
EFIAPI
InterlockedCompareExchange32 (
  IN OUT  volatile UINT32  *Value,
  IN      UINT32           CompareValue,
  IN      UINT32           ExchangeValue
  )
{
  ASSERT (Value != NULL);
  return InternalSyncCompareExchange32 (Value, CompareValue, ExchangeValue);
}

extern "C"
UINT64
EFIAPI
InternalSyncCompareExchange64 (
  IN OUT  volatile UINT64  *Value,
  IN      UINT64           CompareValue,
  IN      UINT64           ExchangeValue
  )
{
  asm volatile (
    "lock               \n\t"
    "cmpxchg   %1, %2   \n\t"
    : "+a" (CompareValue),   
      "+m" (*Value)          
    : "r"  (ExchangeValue)    
    : "memory",
      "cc"
  );
  return CompareValue;
}

extern "C"
UINT64
EFIAPI
InterlockedCompareExchange64 (
  IN OUT  volatile UINT64  *Value,
  IN      UINT64           CompareValue,
  IN      UINT64           ExchangeValue
  )
{
  ASSERT (Value != NULL);
  return InternalSyncCompareExchange64 (Value, CompareValue, ExchangeValue);
}


extern "C" VOID *
EFIAPI
InterlockedCompareExchangePointer (
  IN OUT  VOID                      *volatile  *Value,
  IN      VOID                                 *CompareValue,
  IN      VOID                                 *ExchangeValue
  )
{
  UINT8  SizeOfValue;

  SizeOfValue = sizeof (*Value);

  switch (SizeOfValue) {
    case sizeof (UINT32):
      return (VOID *)(UINTN)InterlockedCompareExchange32 (
                              (volatile UINT32 *)Value,
                              (UINT32)(UINTN)CompareValue,
                              (UINT32)(UINTN)ExchangeValue
                              );
    case sizeof (UINT64):
      return (VOID *)(UINTN)InterlockedCompareExchange64 (
                              (volatile UINT64 *)Value,
                              (UINT64)(UINTN)CompareValue,
                              (UINT64)(UINTN)ExchangeValue
                              );
    default:
      ASSERT (FALSE);
      return NULL;
  }
}

extern "C" BOOLEAN
EFIAPI
AcquireSpinLockOrFail (
  IN OUT  SPIN_LOCK  *SpinLock
  )
{
  SPIN_LOCK  LockValue;

  ASSERT (SpinLock != NULL);

  LockValue = *SpinLock;
  ASSERT (SPIN_LOCK_ACQUIRED == LockValue || SPIN_LOCK_RELEASED == LockValue);

  return (BOOLEAN)(
                   InterlockedCompareExchangePointer (
                     (VOID **)SpinLock,
                     (VOID *)SPIN_LOCK_RELEASED,
                     (VOID *)SPIN_LOCK_ACQUIRED
                     ) == (VOID *)SPIN_LOCK_RELEASED
                   );
}

extern "C" SPIN_LOCK *
EFIAPI
AcquireSpinLock (
  IN OUT  SPIN_LOCK  *SpinLock
  )
{
  UINT64  Current;
  UINT64  Previous;
  UINT64  Total;
  UINT64  Start;
  UINT64  End;
  UINT64  Timeout;
  INT64   Cycle;
  INT64   Delta;
 
  while (!AcquireSpinLockOrFail (SpinLock)) {
    asm volatile ("pause");
  } 
  return SpinLock;
}


extern "C" SPIN_LOCK *
EFIAPI
ReleaseSpinLock (
  IN OUT  SPIN_LOCK  *SpinLock
  )
{
  SPIN_LOCK  LockValue;

  ASSERT (SpinLock != NULL);

  LockValue = *SpinLock;
  ASSERT (SPIN_LOCK_ACQUIRED == LockValue || SPIN_LOCK_RELEASED == LockValue);

  __atomic_store_n (SpinLock, SPIN_LOCK_RELEASED, __ATOMIC_RELEASE);
  return SpinLock;
}
