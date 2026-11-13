#include <efi.hpp>
extern "C" {
	#include <Library/SerialPortLib.h> 
	#include <Library/RegisterFilterLib.h> 
}

UINT16  gUartBase = 0x3F8;
UINTN   gBps      = 115200;
UINT8   gData     = 8;
UINT8   gStop     = 1;
UINT8   gParity   = 0;
UINT8   gBreakSet = 0;

#define BAUD_LOW_OFFSET    0x00
#define BAUD_HIGH_OFFSET   0x01
#define IER_OFFSET         0x01
#define LCR_SHADOW_OFFSET  0x01
#define FCR_SHADOW_OFFSET  0x02
#define IR_CONTROL_OFFSET  0x02
#define FCR_OFFSET         0x02
#define EIR_OFFSET         0x02
#define BSR_OFFSET         0x03
#define LCR_OFFSET         0x03
#define MCR_OFFSET         0x04
#define LSR_OFFSET         0x05
#define MSR_OFFSET         0x06 
#define LSR_TXRDY  0x20
#define LSR_RXDA   0x01
#define DLAB       0x01
#define FCR_FIFOE  0x01
#define FCR_CLEAR  0x06
#define MCR_DTRC   0x01
#define MCR_RTS    0x02
#define MCR_OUT2   0x08
#define MSR_CTS    0x10
#define MSR_DSR    0x20
#define MSR_RI     0x40
#define MSR_DCD    0x80

#define SERIAL_TXRDY_RETRY 0x10000
#define SERIAL_LSR_NOT_PRESENT 0xFF

enum class serial_mode_t : UINT32
{
  FIRMWARE = 0,
  RUNTIME = 1
};

static volatile UINT32 gSerialMode = static_cast<UINT32>(serial_mode_t::FIRMWARE);
// One physical UART, shared by every vCPU and the root-mode logger.
static SPIN_LOCK gSerialLock = SPIN_LOCK_RELEASED;

extern "C" BOOLEAN
EFIAPI
FilterBeforeIoRead (
  IN FILTER_IO_WIDTH  Width,
  IN UINTN            Address,
  IN OUT VOID         *Buffer
  )
{
  return TRUE;
}

extern "C" VOID
EFIAPI
FilterAfterIoRead (
  IN FILTER_IO_WIDTH  Width,
  IN UINTN            Address,
  IN VOID             *Buffer
  )
{
  return;
}

extern "C" UINT8 EFIAPI IoRead8 (IN UINTN  Port)
{
  UINT8    Data;
  BOOLEAN  Flag;
  Flag = FilterBeforeIoRead(FilterWidth8, Port, &Data);
  if (Flag) { 
	__asm__ __volatile__ ("in %b0, %w1" : "=a" (Data) : "d" ((UINT16)Port));
  }
  FilterAfterIoRead(FilterWidth8, Port, &Data);
  return Data;
}

extern "C" VOID
EFIAPI
FilterAfterIoWrite (
  IN FILTER_IO_WIDTH  Width,
  IN UINTN            Address,
  IN VOID             *Buffer
  )
{
  return;
}


extern "C" BOOLEAN EFIAPI FilterBeforeIoWrite (
  IN FILTER_IO_WIDTH  Width,
  IN UINTN            Address,
  IN VOID             *Buffer
  )
{
  return TRUE;
}

extern "C" UINT8
EFIAPI
IoWrite8 (
  IN      UINTN  Port,
  IN      UINT8  Value
  )
{
  BOOLEAN  Flag;
  Flag = FilterBeforeIoWrite(FilterWidth8, Port, &Value);
  if (Flag) { 
	__asm__ __volatile__ ("out %w1, %b0" : : "a" (Value), "d" ((UINT16)Port));
  }
  FilterAfterIoWrite(FilterWidth8, Port, &Value);
  return Value;
}

static void serial_port_program()
{
  UINTN  Divisor;
  UINT8  OutputData;
  UINT8  Data;

  Data = (UINT8)(gData - (UINT8)5);
  Divisor = 115200 / gBps;

  IoWrite8((UINT16)gUartBase + LCR_OFFSET, (UINT8)(IoRead8((UINT16)gUartBase + LCR_OFFSET) & 0x7F));
  IoWrite8 ((UINT16)gUartBase + IER_OFFSET, 0x00);

  OutputData = (UINT8)((DLAB << 7) | (gBreakSet << 6) | (gParity << 3) | (gStop << 2) | Data);
  IoWrite8 ((UINT16)gUartBase + LCR_OFFSET, OutputData);
  IoWrite8 ((UINT16)gUartBase + BAUD_HIGH_OFFSET, (UINT8)(Divisor >> 8));
  IoWrite8 ((UINT16)gUartBase + BAUD_LOW_OFFSET, (UINT8)(Divisor & 0xff));

  OutputData = (UINT8)((gBreakSet << 6) | (gParity << 3) | (gStop << 2) | Data);
  IoWrite8 ((UINT16)gUartBase + LCR_OFFSET, OutputData);

  IoWrite8 ((UINT16)gUartBase + FCR_OFFSET, 0x00);
  IoWrite8 ((UINT16)gUartBase + FCR_OFFSET, (UINT8)(FCR_FIFOE | FCR_CLEAR));
  IoWrite8 ((UINT16)gUartBase + MCR_OFFSET, (UINT8)(MCR_DTRC | MCR_RTS | MCR_OUT2));
}

static BOOLEAN serial_is_runtime()
{
  return gSerialMode == static_cast<UINT32>(serial_mode_t::RUNTIME);
}

// Caller holds gSerialLock.
static BOOLEAN serial_wait_tx_locked()
{
  for (UINTN retry = SERIAL_TXRDY_RETRY; retry; --retry) {
    const UINT8 status = IoRead8(gUartBase + LSR_OFFSET);
    if (status == SERIAL_LSR_NOT_PRESENT) return FALSE;
    if (status & LSR_TXRDY) return TRUE;
    asm volatile("pause");
  }
  return FALSE;
}

static UINTN serial_port_write_bytes(UINT8* Buffer, UINTN NumberOfBytes)
{
  // Try-lock also avoids deadlock if an NMI logs while this CPU owns the UART.
  // Logging is best effort: contention/timeout returns a short write.
  if (!Buffer || !NumberOfBytes) return 0;
  if (!AcquireSpinLockOrFail(&gSerialLock)) return 0;
  const BOOLEAN program = !serial_is_runtime();
  if (program) serial_port_program();

  UINTN written = 0;
  while (written < NumberOfBytes) {
    if (!serial_wait_tx_locked()) {
      if (!program) break;
      serial_port_program();
      if (!serial_wait_tx_locked()) break;
    }
    IoWrite8(gUartBase, Buffer[written++]);
  }
  ReleaseSpinLock(&gSerialLock);
  return written;
}

extern "C" RETURN_STATUS
EFIAPI
SerialPortInitialize (
  VOID
  )
{
  if (!AcquireSpinLockOrFail(&gSerialLock)) return RETURN_NOT_READY;
  if (!serial_is_runtime()) serial_port_program();
  ReleaseSpinLock(&gSerialLock);
  return RETURN_SUCCESS;
}


extern "C" UINTN
EFIAPI
SerialPortWrite (
  IN UINT8  *Buffer,
  IN UINTN  NumberOfBytes
  )
{
  return serial_port_write_bytes(Buffer, NumberOfBytes);
}

extern "C" UINTN
EFIAPI
DebugSerialWrite (
  IN UINT8 *Buffer,
  IN UINTN NumberOfBytes
  )
{
  return serial_port_write_bytes(Buffer, NumberOfBytes);
}

extern "C" VOID
EFIAPI
DebugSerialSetRuntimeMode (
  VOID
  )
{
  gSerialMode = static_cast<UINT32>(serial_mode_t::RUNTIME);
}

extern "C" BOOLEAN
EFIAPI
DebugSerialIsRuntimeMode (
  VOID
  )
{
  return serial_is_runtime();
}

extern "C" BOOLEAN
EFIAPI
DebugSerialReadByte (
  OUT UINT8 *Byte
  )
{
  // During runtime Windows owns RX. A root reader would steal its input.
  if (Byte == NULL || serial_is_runtime() || !AcquireSpinLockOrFail(&gSerialLock)) {
    return FALSE;
  }

  *Byte = 0;
  auto Status = IoRead8((UINT16)gUartBase + LSR_OFFSET);
  if (Status == SERIAL_LSR_NOT_PRESENT || (Status & LSR_RXDA) == 0) {
    ReleaseSpinLock(&gSerialLock);
    return FALSE;
  }

  *Byte = IoRead8((UINT16)gUartBase);
  ReleaseSpinLock(&gSerialLock);
  return TRUE;
}

extern "C" UINT16
EFIAPI
DebugSerialPortBase (
  VOID
  )
{
  return gUartBase;
}
