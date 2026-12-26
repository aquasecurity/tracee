package events

import (
	"syscall"
	"testing"
	"unsafe"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	pb "github.com/aquasecurity/tracee/api/v1beta1"
	"github.com/aquasecurity/tracee/common/timeutil"
)

type fdPathMapStub struct {
	lookup func(unsafe.Pointer) ([]byte, error)
}

func (m fdPathMapStub) GetValue(key unsafe.Pointer) ([]byte, error) {
	return m.lookup(key)
}

func TestParseDataFieldsFDs(t *testing.T) {
	require.NoError(t, timeutil.Init(timeutil.CLOCK_BOOTTIME))
	require.NotZero(t, timeutil.GetBootTimeNS())

	const bootTimestamp uint64 = 123456789
	const hostPID, hostTID = 1000, 1001
	timestamp := timeutil.BootToEpochNS(bootTimestamp)

	t.Run("lookup uses syscall entry time", func(t *testing.T) {
		data := []*pb.EventValue{{Name: "fd", Value: &pb.EventValue_Int32{Int32: 3}}}
		lookups := 0
		pathMap := fdPathMapStub{lookup: func(key unsafe.Pointer) ([]byte, error) {
			lookups++
			if *(*uint64)(key) != bootTimestamp {
				return nil, syscall.ENOENT
			}
			path := make([]byte, 64)
			copy(path, "/tmp/worker-1")
			return path, nil
		}}

		require.NoError(t, ParseDataFieldsFDs(data, timestamp, hostPID, hostTID, pathMap))
		assert.Equal(t, 1, lookups)
		assert.Equal(t, "3=/tmp/worker-1", data[0].GetStr())
	})

	t.Run("lookup failure leaves fd unchanged", func(t *testing.T) {
		data := []*pb.EventValue{{Name: "fd", Value: &pb.EventValue_Int32{Int32: 3}}}
		pathMap := fdPathMapStub{lookup: func(unsafe.Pointer) ([]byte, error) {
			return nil, syscall.ENOENT
		}}

		err := ParseDataFieldsFDs(data, timestamp, hostPID, hostTID, pathMap)
		require.ErrorIs(t, err, syscall.ENOENT)
		assert.Equal(t, &pb.EventValue_Int32{Int32: 3}, data[0].Value)
	})
}

func TestParseDataFieldsFDsKey(t *testing.T) {
	require.NoError(t, timeutil.Init(timeutil.CLOCK_BOOTTIME))
	require.Equal(t, uintptr(16), unsafe.Sizeof(fdArgPathKey{}))

	// Model the C key as two native-endian u64 words: timestamp, then pid_tgid.
	// Every entry has the same fd number, so the event's identity must select the path.
	paths := map[[2]uint64]string{
		{100, uint64(1000)<<32 | 1001}: "/tmp/thread-1",
		{100, uint64(1000)<<32 | 1002}: "/tmp/thread-2",
		{100, uint64(2000)<<32 | 1001}: "/tmp/other-process",
		{101, uint64(1000)<<32 | 1001}: "/tmp/reused-fd",
	}
	pathMap := fdPathMapStub{lookup: func(key unsafe.Pointer) ([]byte, error) {
		path, ok := paths[*(*[2]uint64)(key)]
		if !ok {
			return nil, syscall.ENOENT
		}
		value := make([]byte, 64)
		copy(value, path)
		return value, nil
	}}

	for _, tt := range []struct {
		name      string
		timestamp uint64
		hostPID   int
		hostTID   int
		path      string
	}{
		{"first thread", 100, 1000, 1001, "/tmp/thread-1"},
		{"same timestamp, different thread", 100, 1000, 1002, "/tmp/thread-2"},
		{"same timestamp, different process", 100, 2000, 1001, "/tmp/other-process"},
		{"same thread, later syscall", 101, 1000, 1001, "/tmp/reused-fd"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			data := []*pb.EventValue{{Name: "fd", Value: &pb.EventValue_Int32{Int32: 3}}}
			err := ParseDataFieldsFDs(data, timeutil.BootToEpochNS(tt.timestamp), tt.hostPID, tt.hostTID, pathMap)
			require.NoError(t, err)
			assert.Equal(t, "3="+tt.path, data[0].GetStr())
		})
	}
}

func TestGetFieldValue(t *testing.T) {
	t.Parallel()

	data := []*pb.EventValue{
		{
			Name:  "arg1",
			Value: &pb.EventValue_Int32{Int32: 42},
		},
		{
			Name:  "arg2",
			Value: &pb.EventValue_Str{Str: "test"},
		},
	}

	t.Run("Found", func(t *testing.T) {
		field := GetFieldValue(data, "arg1")
		require.NotNil(t, field)
		assert.Equal(t, "arg1", field.Name)
		assert.Equal(t, int32(42), field.Value.(*pb.EventValue_Int32).Int32)
	})

	t.Run("Not found", func(t *testing.T) {
		field := GetFieldValue(data, "nonexistent")
		assert.Nil(t, field)
	})
}

func TestParseDataFields(t *testing.T) {
	t.Parallel()

	t.Run("Parse SysEnter syscall", func(t *testing.T) {
		t.Parallel()

		data := []*pb.EventValue{
			{
				Name:  "syscall",
				Value: &pb.EventValue_Int32{Int32: int32(Openat)},
			},
		}

		err := ParseDataFields(data, int(SysEnter))
		require.NoError(t, err)

		syscallField := GetFieldValue(data, "syscall")
		require.NotNil(t, syscallField)

		// Should be converted to string with syscall name
		strVal, ok := syscallField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "syscall should be converted to string")
		assert.Equal(t, "openat", strVal.Str)
	})

	t.Run("Parse mmap prot", func(t *testing.T) {
		t.Parallel()

		// PROT_READ | PROT_WRITE = 0x1 | 0x2 = 0x3
		data := []*pb.EventValue{
			{
				Name:  "prot",
				Value: &pb.EventValue_Int32{Int32: 0x3},
			},
		}

		err := ParseDataFields(data, int(Mmap))
		require.NoError(t, err)

		protField := GetFieldValue(data, "prot")
		require.NotNil(t, protField)

		// Should be converted to string
		strVal, ok := protField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "prot should be converted to string")
		assert.Contains(t, strVal.Str, "PROT_")
	})

	t.Run("Parse mmap flags", func(t *testing.T) {
		t.Parallel()

		// MAP_PRIVATE | MAP_ANONYMOUS = 0x2 | 0x20 = 0x22
		data := []*pb.EventValue{
			{
				Name:  "flags",
				Value: &pb.EventValue_Int32{Int32: 0x22},
			},
		}

		err := ParseDataFields(data, int(Mmap))
		require.NoError(t, err)

		flagsField := GetFieldValue(data, "flags")
		require.NotNil(t, flagsField)

		// Should be converted to string
		strVal, ok := flagsField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "mmap flags should be converted to string")
		assert.Contains(t, strVal.Str, "MAP_")
	})

	t.Run("Parse setns nstype", func(t *testing.T) {
		t.Parallel()

		// CLONE_NEWNET = 0x40000000
		data := []*pb.EventValue{
			{
				Name:  "nstype",
				Value: &pb.EventValue_Int32{Int32: 0x40000000},
			},
		}

		err := ParseDataFields(data, int(Setns))
		require.NoError(t, err)

		nstypeField := GetFieldValue(data, "nstype")
		require.NotNil(t, nstypeField)

		// Should be converted to string
		strVal, ok := nstypeField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "nstype should be converted to string")
		assert.Equal(t, "CLONE_NEWNET", strVal.Str)
	})

	t.Run("Parse setns nstype zero", func(t *testing.T) {
		t.Parallel()

		// 0 = any namespace type
		data := []*pb.EventValue{
			{
				Name:  "nstype",
				Value: &pb.EventValue_Int32{Int32: 0},
			},
		}

		err := ParseDataFields(data, int(Setns))
		require.NoError(t, err)

		nstypeField := GetFieldValue(data, "nstype")
		require.NotNil(t, nstypeField)

		// Should be converted to string "0"
		strVal, ok := nstypeField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "nstype should be converted to string")
		assert.Equal(t, "0", strVal.Str)
	})

	t.Run("Parse setns nstype multiple", func(t *testing.T) {
		t.Parallel()

		// CLONE_NEWNS | CLONE_NEWNET = 0x20000 | 0x40000000
		data := []*pb.EventValue{
			{
				Name:  "nstype",
				Value: &pb.EventValue_Int32{Int32: 0x40020000},
			},
		}

		err := ParseDataFields(data, int(Setns))
		require.NoError(t, err)

		nstypeField := GetFieldValue(data, "nstype")
		require.NotNil(t, nstypeField)

		// Should be converted to string with both types
		strVal, ok := nstypeField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "nstype should be converted to string")
		assert.Contains(t, strVal.Str, "CLONE_NEW")
	})

	t.Run("Parse socket domain", func(t *testing.T) {
		t.Parallel()

		// AF_INET = 2
		data := []*pb.EventValue{
			{
				Name:  "domain",
				Value: &pb.EventValue_Int32{Int32: 2},
			},
		}

		err := ParseDataFields(data, int(Socket))
		require.NoError(t, err)

		domainField := GetFieldValue(data, "domain")
		require.NotNil(t, domainField)

		// Should be converted to string
		strVal, ok := domainField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "domain should be converted to string")
		assert.Equal(t, "AF_INET", strVal.Str)
	})

	t.Run("Parse socket type", func(t *testing.T) {
		t.Parallel()

		// SOCK_STREAM = 1
		data := []*pb.EventValue{
			{
				Name:  "type",
				Value: &pb.EventValue_Int32{Int32: 1},
			},
		}

		err := ParseDataFields(data, int(Socket))
		require.NoError(t, err)

		typeField := GetFieldValue(data, "type")
		require.NotNil(t, typeField)

		// Should be converted to string
		strVal, ok := typeField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "type should be converted to string")
		assert.Contains(t, strVal.Str, "SOCK_")
	})

	t.Run("Parse capability", func(t *testing.T) {
		t.Parallel()

		// CAP_SYS_ADMIN = 21
		data := []*pb.EventValue{
			{
				Name:  "cap",
				Value: &pb.EventValue_Int32{Int32: 21},
			},
		}

		err := ParseDataFields(data, int(CapCapable))
		require.NoError(t, err)

		capField := GetFieldValue(data, "cap")
		require.NotNil(t, capField)

		// Should be converted to string
		strVal, ok := capField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "cap should be converted to string")
		assert.Equal(t, "CAP_SYS_ADMIN", strVal.Str)
	})

	t.Run("Parse open flags", func(t *testing.T) {
		t.Parallel()

		// O_RDWR | O_CREAT = 0x2 | 0x40 = 0x42
		data := []*pb.EventValue{
			{
				Name:  "flags",
				Value: &pb.EventValue_Int32{Int32: 0x42},
			},
		}

		err := ParseDataFields(data, int(Open))
		require.NoError(t, err)

		flagsEv := GetFieldValue(data, "flags")
		require.NotNil(t, flagsEv)

		// Should be converted to string
		strVal, ok := flagsEv.Value.(*pb.EventValue_Str)
		require.True(t, ok, "flags should be converted to string")
		assert.Contains(t, strVal.Str, "O_")
	})

	t.Run("Parse clone flags", func(t *testing.T) {
		t.Parallel()

		// CLONE_VM = 0x100
		data := []*pb.EventValue{
			{
				Name:  "flags",
				Value: &pb.EventValue_UInt64{UInt64: 0x100},
			},
		}

		err := ParseDataFields(data, int(Clone))
		require.NoError(t, err)

		flagsEv := GetFieldValue(data, "flags")
		require.NotNil(t, flagsEv)

		// Should be converted to string
		strVal, ok := flagsEv.Value.(*pb.EventValue_Str)
		require.True(t, ok, "flags should be converted to string")
		assert.Contains(t, strVal.Str, "CLONE_")
	})

	t.Run("Parse BPF command", func(t *testing.T) {
		t.Parallel()

		// BPF_PROG_LOAD = 5
		data := []*pb.EventValue{
			{
				Name:  "cmd",
				Value: &pb.EventValue_Int32{Int32: 5},
			},
		}

		err := ParseDataFields(data, int(Bpf))
		require.NoError(t, err)

		cmdField := GetFieldValue(data, "cmd")
		require.NotNil(t, cmdField)

		// Should be converted to string
		strVal, ok := cmdField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "cmd should be converted to string")
		assert.Contains(t, strVal.Str, "BPF_")
	})

	t.Run("Parse prctl option", func(t *testing.T) {
		t.Parallel()

		// PR_SET_NAME = 15
		data := []*pb.EventValue{
			{
				Name:  "option",
				Value: &pb.EventValue_Int32{Int32: 15},
			},
		}

		err := ParseDataFields(data, int(Prctl))
		require.NoError(t, err)

		optionField := GetFieldValue(data, "option")
		require.NotNil(t, optionField)

		// Should be converted to string
		strVal, ok := optionField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "option should be converted to string")
		assert.Contains(t, strVal.Str, "PR_")
	})

	t.Run("Parse access mode", func(t *testing.T) {
		t.Parallel()

		// R_OK | W_OK = 0x4 | 0x2 = 0x6
		data := []*pb.EventValue{
			{
				Name:  "mode",
				Value: &pb.EventValue_Int32{Int32: 0x6},
			},
		}

		err := ParseDataFields(data, int(Access))
		require.NoError(t, err)

		modeField := GetFieldValue(data, "mode")
		require.NotNil(t, modeField)

		// Should be converted to string
		strVal, ok := modeField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "mode should be converted to string")
		assert.Contains(t, strVal.Str, "_OK")
	})

	t.Run("Parse BPF prog type", func(t *testing.T) {
		t.Parallel()

		// BPF_PROG_TYPE_KPROBE = 6
		data := []*pb.EventValue{
			{
				Name:  "prog_type",
				Value: &pb.EventValue_Int32{Int32: 6},
			},
		}

		err := ParseDataFields(data, int(BpfAttach))
		require.NoError(t, err)

		progTypeField := GetFieldValue(data, "prog_type")
		require.NotNil(t, progTypeField)

		// Should be converted to string
		strVal, ok := progTypeField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "prog_type should be converted to string")
		assert.Contains(t, strVal.Str, "BPF_PROG_TYPE_")
	})

	t.Run("Parse BPF helpers", func(t *testing.T) {
		t.Parallel()

		// Set bit 1 (helper 1) and bit 10 (helper 10)
		helpersArray := []uint64{(1 << 1) | (1 << 10)}
		data := []*pb.EventValue{
			{
				Name:  "prog_helpers",
				Value: &pb.EventValue_UInt64Array{UInt64Array: &pb.UInt64Array{Value: helpersArray}},
			},
		}

		err := ParseDataFields(data, int(BpfAttach))
		require.NoError(t, err)

		helpersField := GetFieldValue(data, "prog_helpers")
		require.NotNil(t, helpersField)

		// Should be converted to string array
		strArrayVal, ok := helpersField.Value.(*pb.EventValue_StrArray)
		require.True(t, ok, "prog_helpers should be converted to string array")
		require.NotEmpty(t, strArrayVal.StrArray.Value)
		// Should have 2 helpers
		assert.Len(t, strArrayVal.StrArray.Value, 2)
	})

	t.Run("Parse BPF attach type", func(t *testing.T) {
		t.Parallel()

		// kprobe = 2
		data := []*pb.EventValue{
			{
				Name:  "attach_type",
				Value: &pb.EventValue_Int32{Int32: 2},
			},
		}

		err := ParseDataFields(data, int(BpfAttach))
		require.NoError(t, err)

		attachTypeField := GetFieldValue(data, "attach_type")
		require.NotNil(t, attachTypeField)

		// Should be converted to string
		strVal, ok := attachTypeField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "attach_type should be converted to string")
		assert.Equal(t, "kprobe", strVal.Str)
	})

	t.Run("Parse MemProtAlert", func(t *testing.T) {
		t.Parallel()

		data := []*pb.EventValue{
			{
				Name:  "alert",
				Value: &pb.EventValue_UInt32{UInt32: 1},
			},
			{
				Name:  "prot",
				Value: &pb.EventValue_Int32{Int32: 0x7}, // PROT_READ|PROT_WRITE|PROT_EXEC
			},
			{
				Name:  "prev_prot",
				Value: &pb.EventValue_Int32{Int32: 0x3}, // PROT_READ|PROT_WRITE
			},
		}

		err := ParseDataFields(data, int(MemProtAlert))
		require.NoError(t, err)

		alertField := GetFieldValue(data, "alert")
		require.NotNil(t, alertField)
		strVal, ok := alertField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "alert should be converted to string")
		assert.NotEmpty(t, strVal.Str)

		protField := GetFieldValue(data, "prot")
		require.NotNil(t, protField)
		strVal, ok = protField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "prot should be converted to string")
		assert.Contains(t, strVal.Str, "PROT_")

		prevProtField := GetFieldValue(data, "prev_prot")
		require.NotNil(t, prevProtField)
		strVal, ok = prevProtField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "prev_prot should be converted to string")
		assert.Contains(t, strVal.Str, "PROT_")
	})

	t.Run("No parsing for unrelated events", func(t *testing.T) {
		t.Parallel()

		// Event with an ID that doesn't need parsing
		data := []*pb.EventValue{
			{
				Name:  "some_arg",
				Value: &pb.EventValue_Int32{Int32: 42},
			},
		}

		err := ParseDataFields(data, int(SchedProcessFork))
		require.NoError(t, err)

		// Argument should remain unchanged
		someArgField := GetFieldValue(data, "some_arg")
		require.NotNil(t, someArgField)
		intVal, ok := someArgField.Value.(*pb.EventValue_Int32)
		require.True(t, ok, "some_arg should remain as int32")
		assert.Equal(t, int32(42), intVal.Int32)
	})

	t.Run("Missing argument doesn't cause error", func(t *testing.T) {
		t.Parallel()

		// Parsing SysEnter but syscall arg is missing
		data := []*pb.EventValue{
			{
				Name:  "other_arg",
				Value: &pb.EventValue_Int32{Int32: 42},
			},
		}

		err := ParseDataFields(data, int(SysEnter))
		require.NoError(t, err)
	})

	t.Run("Wrong type doesn't cause panic", func(t *testing.T) {
		t.Parallel()

		// syscall arg should be int32 but provided as string
		data := []*pb.EventValue{
			{
				Name:  "syscall",
				Value: &pb.EventValue_Str{Str: "not_a_number"},
			},
		}

		err := ParseDataFields(data, int(SysEnter))
		require.NoError(t, err)

		// Value should remain unchanged
		syscallField := GetFieldValue(data, "syscall")
		require.NotNil(t, syscallField)
		strVal, ok := syscallField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "syscall should remain as string")
		assert.Equal(t, "not_a_number", strVal.Str)
	})

	t.Run("Empty data slice", func(t *testing.T) {
		t.Parallel()

		data := []*pb.EventValue{}
		err := ParseDataFields(data, int(SysEnter))
		require.NoError(t, err)
	})

	t.Run("Nil values in data", func(t *testing.T) {
		t.Parallel()

		data := []*pb.EventValue{
			{
				Name:  "arg1",
				Value: nil,
			},
		}

		err := ParseDataFields(data, int(SysEnter))
		require.NoError(t, err)
	})

	t.Run("Pointer values formatted as hex", func(t *testing.T) {
		t.Parallel()

		data := []*pb.EventValue{
			{
				Name:  "ptr",
				Value: &pb.EventValue_Pointer{Pointer: 0x12345678abcd},
			},
			{
				Name:  "another_ptr",
				Value: &pb.EventValue_Pointer{Pointer: 0xdeadbeef},
			},
		}

		err := ParseDataFields(data, int(SchedProcessFork))
		require.NoError(t, err)

		// Verify pointers are converted to hex strings
		ptrField := GetFieldValue(data, "ptr")
		require.NotNil(t, ptrField)
		strVal, ok := ptrField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "pointer should be converted to string")
		assert.Equal(t, "0x12345678abcd", strVal.Str)

		anotherPtrField := GetFieldValue(data, "another_ptr")
		require.NotNil(t, anotherPtrField)
		strVal, ok = anotherPtrField.Value.(*pb.EventValue_Str)
		require.True(t, ok, "pointer should be converted to string")
		assert.Equal(t, "0xdeadbeef", strVal.Str)
	})
}

func TestParsePbDirfdAt(t *testing.T) {
	t.Parallel()

	t.Run("AT_FDCWD", func(t *testing.T) {
		dirfdVal := int32(-100) // AT_FDCWD
		field := &pb.EventValue{
			Name:  "dirfd",
			Value: &pb.EventValue_Int32{Int32: dirfdVal},
		}

		parseDirfdAt(field, dirfdVal)

		strVal, ok := field.Value.(*pb.EventValue_Str)
		require.True(t, ok, "dirfd should be converted to string")
		assert.Equal(t, "AT_FDCWD", strVal.Str)
	})

	t.Run("Regular fd", func(t *testing.T) {
		field := &pb.EventValue{
			Name:  "dirfd",
			Value: &pb.EventValue_Int32{Int32: 3},
		}

		parseDirfdAt(field, 3)

		// Should remain unchanged (not AT_FDCWD)
		intVal, ok := field.Value.(*pb.EventValue_Int32)
		require.True(t, ok, "dirfd should remain as int32")
		assert.Equal(t, int32(3), intVal.Int32)
	})
}

func parsedString(t *testing.T, data []*pb.EventValue, name string) string {
	t.Helper()

	field := GetFieldValue(data, name)
	require.NotNil(t, field)
	strVal, ok := field.Value.(*pb.EventValue_Str)
	require.True(t, ok, "%s should be converted to string", name)
	return strVal.Str
}

func TestParseDataFieldsSignedArguments(t *testing.T) {
	t.Parallel()

	t.Run("execveat flags", func(t *testing.T) {
		t.Parallel()

		tests := []struct {
			name     string
			flags    int32
			expected string
		}{
			{name: "zero", flags: 0, expected: ""},
			{name: "AT_EMPTY_PATH", flags: 0x1000, expected: "AT_EMPTY_PATH"},
			{name: "AT_SYMLINK_NOFOLLOW|AT_EMPTY_PATH", flags: 0x1100, expected: "AT_SYMLINK_NOFOLLOW|AT_EMPTY_PATH"},
			{name: "negative flags stay signed", flags: -1, expected: "-1"},
		}

		for _, tt := range tests {
			t.Run(tt.name, func(t *testing.T) {
				t.Parallel()

				data := []*pb.EventValue{
					{Name: "flags", Value: &pb.EventValue_Int32{Int32: tt.flags}},
				}
				require.NoError(t, ParseDataFields(data, int(Execveat)))
				assert.Equal(t, tt.expected, parsedString(t, data, "flags"))
			})
		}
	})

	t.Run("mmap prot and flags", func(t *testing.T) {
		t.Parallel()

		t.Run("valid prot", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "prot", Value: &pb.EventValue_Int32{Int32: 0x3}},
			}
			require.NoError(t, ParseDataFields(data, int(Mmap)))
			assert.Equal(t, "PROT_READ|PROT_WRITE", parsedString(t, data, "prot"))
		})

		t.Run("prot zero is PROT_NONE", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "prot", Value: &pb.EventValue_Int32{Int32: 0}},
			}
			require.NoError(t, ParseDataFields(data, int(Mmap)))
			assert.Equal(t, "PROT_NONE", parsedString(t, data, "prot"))
		})

		t.Run("negative prot stays signed", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "prot", Value: &pb.EventValue_Int32{Int32: -1}},
			}
			require.NoError(t, ParseDataFields(data, int(Mmap)))
			assert.Equal(t, "-1", parsedString(t, data, "prot"))
		})

		t.Run("valid flags", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "flags", Value: &pb.EventValue_Int32{Int32: 0x22}},
			}
			require.NoError(t, ParseDataFields(data, int(Mmap)))
			got := parsedString(t, data, "flags")
			assert.Contains(t, got, "MAP_PRIVATE")
			assert.Contains(t, got, "MAP_ANONYMOUS")
		})

		t.Run("flags zero", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "flags", Value: &pb.EventValue_Int32{Int32: 0}},
			}
			require.NoError(t, ParseDataFields(data, int(Mmap)))
			assert.Equal(t, "", parsedString(t, data, "flags"))
		})

		t.Run("negative flags stay signed", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "flags", Value: &pb.EventValue_Int32{Int32: -1}},
			}
			require.NoError(t, ParseDataFields(data, int(Mmap)))
			assert.Equal(t, "-1", parsedString(t, data, "flags"))
		})
	})

	t.Run("mprotect negative prot stays signed", func(t *testing.T) {
		t.Parallel()

		data := []*pb.EventValue{
			{Name: "prot", Value: &pb.EventValue_Int32{Int32: -1}},
		}
		require.NoError(t, ParseDataFields(data, int(Mprotect)))
		assert.Equal(t, "-1", parsedString(t, data, "prot"))
	})

	t.Run("mem_prot_alert negative prot stays signed", func(t *testing.T) {
		t.Parallel()

		data := []*pb.EventValue{
			{Name: "prot", Value: &pb.EventValue_Int32{Int32: -1}},
			{Name: "prev_prot", Value: &pb.EventValue_Int32{Int32: -1}},
		}
		require.NoError(t, ParseDataFields(data, int(MemProtAlert)))
		assert.Equal(t, "-1", parsedString(t, data, "prot"))
		assert.Equal(t, "-1", parsedString(t, data, "prev_prot"))
	})

	t.Run("security_file_mprotect negative prot stays signed", func(t *testing.T) {
		t.Parallel()

		data := []*pb.EventValue{
			{Name: "prot", Value: &pb.EventValue_Int32{Int32: -1}},
			{Name: "prev_prot", Value: &pb.EventValue_Int32{Int32: -1}},
		}
		require.NoError(t, ParseDataFields(data, int(SecurityFileMprotect)))
		assert.Equal(t, "-1", parsedString(t, data, "prot"))
		assert.Equal(t, "-1", parsedString(t, data, "prev_prot"))
	})

	t.Run("unsigned mmap prot still parses", func(t *testing.T) {
		t.Parallel()

		data := []*pb.EventValue{
			{Name: "prot", Value: &pb.EventValue_UInt64{UInt64: 0x3}},
		}
		require.NoError(t, ParseDataFields(data, int(SecurityMmapFile)))
		assert.Equal(t, "PROT_READ|PROT_WRITE", parsedString(t, data, "prot"))
	})

	t.Run("cap_capable", func(t *testing.T) {
		t.Parallel()

		t.Run("valid capability", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "cap", Value: &pb.EventValue_Int32{Int32: 21}},
			}
			require.NoError(t, ParseDataFields(data, int(CapCapable)))
			assert.Equal(t, "CAP_SYS_ADMIN", parsedString(t, data, "cap"))
		})

		t.Run("zero capability", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "cap", Value: &pb.EventValue_Int32{Int32: 0}},
			}
			require.NoError(t, ParseDataFields(data, int(CapCapable)))
			assert.Equal(t, "CAP_CHOWN", parsedString(t, data, "cap"))
		})

		t.Run("negative capability stays signed", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "cap", Value: &pb.EventValue_Int32{Int32: -1}},
			}
			require.NoError(t, ParseDataFields(data, int(CapCapable)))
			assert.Equal(t, "-1", parsedString(t, data, "cap"))
		})
	})

	t.Run("ptrace request", func(t *testing.T) {
		t.Parallel()

		t.Run("valid request", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "request", Value: &pb.EventValue_Int64{Int64: 0}},
			}
			require.NoError(t, ParseDataFields(data, int(Ptrace)))
			assert.Equal(t, "PTRACE_TRACEME", parsedString(t, data, "request"))
		})

		t.Run("negative request stays signed", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "request", Value: &pb.EventValue_Int64{Int64: -1}},
			}
			require.NoError(t, ParseDataFields(data, int(Ptrace)))
			assert.Equal(t, "-1", parsedString(t, data, "request"))
		})
	})

	t.Run("prctl option", func(t *testing.T) {
		t.Parallel()

		t.Run("valid option", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "option", Value: &pb.EventValue_Int32{Int32: 15}},
			}
			require.NoError(t, ParseDataFields(data, int(Prctl)))
			assert.Equal(t, "PR_SET_NAME", parsedString(t, data, "option"))
		})

		t.Run("negative option stays signed", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "option", Value: &pb.EventValue_Int32{Int32: -1}},
			}
			require.NoError(t, ParseDataFields(data, int(Prctl)))
			assert.Equal(t, "-1", parsedString(t, data, "option"))
		})
	})

	t.Run("open flags", func(t *testing.T) {
		t.Parallel()

		t.Run("valid flags", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "flags", Value: &pb.EventValue_Int32{Int32: 0x42}},
			}
			require.NoError(t, ParseDataFields(data, int(Open)))
			got := parsedString(t, data, "flags")
			assert.Contains(t, got, "O_RDWR")
			assert.Contains(t, got, "O_CREAT")
		})

		t.Run("zero flags is O_RDONLY", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "flags", Value: &pb.EventValue_Int32{Int32: 0}},
			}
			require.NoError(t, ParseDataFields(data, int(Open)))
			assert.Equal(t, "O_RDONLY", parsedString(t, data, "flags"))
		})

		t.Run("negative flags stay signed", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "flags", Value: &pb.EventValue_Int32{Int32: -1}},
			}
			require.NoError(t, ParseDataFields(data, int(Open)))
			assert.Equal(t, "-1", parsedString(t, data, "flags"))
		})
	})

	t.Run("access mode", func(t *testing.T) {
		t.Parallel()

		t.Run("valid mode", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "mode", Value: &pb.EventValue_Int32{Int32: 0x6}},
			}
			require.NoError(t, ParseDataFields(data, int(Access)))
			got := parsedString(t, data, "mode")
			assert.Contains(t, got, "R_OK")
			assert.Contains(t, got, "W_OK")
		})

		t.Run("zero mode is F_OK", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "mode", Value: &pb.EventValue_Int32{Int32: 0}},
			}
			require.NoError(t, ParseDataFields(data, int(Access)))
			assert.Equal(t, "F_OK", parsedString(t, data, "mode"))
		})

		t.Run("negative mode stays signed", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "mode", Value: &pb.EventValue_Int32{Int32: -1}},
			}
			require.NoError(t, ParseDataFields(data, int(Access)))
			assert.Equal(t, "-1", parsedString(t, data, "mode"))
		})
	})

	t.Run("faccessat flags", func(t *testing.T) {
		t.Parallel()

		t.Run("valid flags", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "flags", Value: &pb.EventValue_Int32{Int32: 0x100}},
			}
			require.NoError(t, ParseDataFields(data, int(Faccessat)))
			assert.Equal(t, "AT_SYMLINK_NOFOLLOW", parsedString(t, data, "flags"))
		})

		t.Run("zero flags", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "flags", Value: &pb.EventValue_Int32{Int32: 0}},
			}
			require.NoError(t, ParseDataFields(data, int(Faccessat)))
			assert.Equal(t, "", parsedString(t, data, "flags"))
		})

		t.Run("negative flags stay signed", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "flags", Value: &pb.EventValue_Int32{Int32: -1}},
			}
			require.NoError(t, ParseDataFields(data, int(Faccessat)))
			assert.Equal(t, "-1", parsedString(t, data, "flags"))
		})
	})

	t.Run("fchmodat flags", func(t *testing.T) {
		t.Parallel()

		t.Run("valid flags", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "mode", Value: &pb.EventValue_UInt32{UInt32: 0}},
				{Name: "flags", Value: &pb.EventValue_Int32{Int32: 0x100}},
			}
			require.NoError(t, ParseDataFields(data, int(Fchmodat)))
			assert.Equal(t, "AT_SYMLINK_NOFOLLOW", parsedString(t, data, "flags"))
		})

		t.Run("negative flags stay signed", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "flags", Value: &pb.EventValue_Int32{Int32: -1}},
			}
			require.NoError(t, ParseDataFields(data, int(Fchmodat)))
			assert.Equal(t, "-1", parsedString(t, data, "flags"))
		})
	})

	t.Run("socket domain and type", func(t *testing.T) {
		t.Parallel()

		t.Run("valid values", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "domain", Value: &pb.EventValue_Int32{Int32: 2}},
				{Name: "type", Value: &pb.EventValue_Int32{Int32: 1}},
			}
			require.NoError(t, ParseDataFields(data, int(Socket)))
			assert.Equal(t, "AF_INET", parsedString(t, data, "domain"))
			assert.Contains(t, parsedString(t, data, "type"), "SOCK_STREAM")
		})

		t.Run("negative values stay signed", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "domain", Value: &pb.EventValue_Int32{Int32: -1}},
				{Name: "type", Value: &pb.EventValue_Int32{Int32: -1}},
			}
			require.NoError(t, ParseDataFields(data, int(Socket)))
			assert.Equal(t, "-1", parsedString(t, data, "domain"))
			assert.Equal(t, "-1", parsedString(t, data, "type"))
		})
	})

	t.Run("bpf cmd", func(t *testing.T) {
		t.Parallel()

		t.Run("valid cmd", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "cmd", Value: &pb.EventValue_Int32{Int32: 5}},
			}
			require.NoError(t, ParseDataFields(data, int(Bpf)))
			assert.Equal(t, "BPF_PROG_LOAD", parsedString(t, data, "cmd"))
		})

		t.Run("zero cmd", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "cmd", Value: &pb.EventValue_Int32{Int32: 0}},
			}
			require.NoError(t, ParseDataFields(data, int(Bpf)))
			assert.Equal(t, "BPF_MAP_CREATE", parsedString(t, data, "cmd"))
		})

		t.Run("negative cmd stays signed", func(t *testing.T) {
			t.Parallel()

			data := []*pb.EventValue{
				{Name: "cmd", Value: &pb.EventValue_Int32{Int32: -1}},
			}
			require.NoError(t, ParseDataFields(data, int(Bpf)))
			assert.Equal(t, "-1", parsedString(t, data, "cmd"))
		})
	})

	t.Run("setns nstype negative stays signed", func(t *testing.T) {
		t.Parallel()

		data := []*pb.EventValue{
			{Name: "nstype", Value: &pb.EventValue_Int32{Int32: -1}},
		}
		require.NoError(t, ParseDataFields(data, int(Setns)))
		assert.Equal(t, "-1", parsedString(t, data, "nstype"))
	})

	t.Run("socketcall call negative stays signed", func(t *testing.T) {
		t.Parallel()

		data := []*pb.EventValue{
			{Name: "call", Value: &pb.EventValue_Int32{Int32: -1}},
		}
		require.NoError(t, ParseDataFields(data, int(Socketcall)))
		assert.Equal(t, "-1", parsedString(t, data, "call"))
	})

	t.Run("setsockopt level and optname negative stay signed", func(t *testing.T) {
		t.Parallel()

		data := []*pb.EventValue{
			{Name: "level", Value: &pb.EventValue_Int32{Int32: -1}},
			{Name: "optname", Value: &pb.EventValue_Int32{Int32: -1}},
		}
		require.NoError(t, ParseDataFields(data, int(Setsockopt)))
		assert.Equal(t, "-1", parsedString(t, data, "level"))
		assert.Equal(t, "-1", parsedString(t, data, "optname"))
	})

	t.Run("bpf prog type negative stays signed", func(t *testing.T) {
		t.Parallel()

		data := []*pb.EventValue{
			{Name: "prog_type", Value: &pb.EventValue_Int32{Int32: -1}},
		}
		require.NoError(t, ParseDataFields(data, int(BpfAttach)))
		assert.Equal(t, "-1", parsedString(t, data, "prog_type"))
	})
}

func TestParseDataFieldsFDsDirfd(t *testing.T) {
	t.Parallel()

	pathMap := fdPathMapStub{lookup: func(unsafe.Pointer) ([]byte, error) {
		return nil, syscall.ENOENT
	}}

	t.Run("AT_FDCWD", func(t *testing.T) {
		t.Parallel()

		data := []*pb.EventValue{
			{Name: "dirfd", Value: &pb.EventValue_Int32{Int32: -100}},
		}
		require.NoError(t, ParseDataFieldsFDs(data, 0, 1, 1, pathMap))
		assert.Equal(t, "AT_FDCWD", parsedString(t, data, "dirfd"))
	})

	t.Run("regular dirfd stays numeric", func(t *testing.T) {
		t.Parallel()

		data := []*pb.EventValue{
			{Name: "dirfd", Value: &pb.EventValue_Int32{Int32: 3}},
		}
		require.NoError(t, ParseDataFieldsFDs(data, 0, 1, 1, pathMap))
		intVal, ok := data[0].Value.(*pb.EventValue_Int32)
		require.True(t, ok, "dirfd should remain as int32")
		assert.Equal(t, int32(3), intVal.Int32)
	})
}
