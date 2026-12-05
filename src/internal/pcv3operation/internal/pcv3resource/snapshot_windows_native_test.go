//go:build windows

package pcv3resource

import (
	"Picocrypt-NG/internal/pcv3operation/internal/pcv3credential"
	"context"
	"errors"
	"io"
	"os"
	"os/exec"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Exercise the real observer on the execution host. The commit preflight for
// job membership is exercised separately with controlled limits.
func TestWindowsNativeResourceSnapshotMatchesObservedMemory(t *testing.T) {
	status, statusOK := readWindowsMemoryStatus()
	privateCommit, privateOK := readWindowsPrivateCommit()
	snapshot := newPlatformSnapshotProvider().Snapshot(context.Background())
	t.Logf("native Windows memory: statusOK=%t privateOK=%t physical=%d commit=%d virtual=%d private=%d snapshotState=%d headroom=%d reserve=%d",
		statusOK, privateOK, status.availablePhysical, status.availableCommit,
		status.availableVirtual, privateCommit, snapshot.state, snapshot.effectiveAvailable, snapshot.codeOwnedReserve)
	if snapshot.source != snapshotSourceWindows || snapshot.platformThreshold != 0 ||
		snapshot.sequence == 0 || snapshot.observedAt.IsZero() {
		t.Fatalf("native snapshot has invalid source or observation metadata: %+v", snapshot)
	}
	if statusOK && privateOK && privateCommit <= status.totalCommit {
		if snapshot.state != snapshotStateReady || snapshot.effectiveAvailable == 0 || snapshot.codeOwnedReserve == 0 {
			t.Fatalf("valid native memory facts must supply headroom: %+v", snapshot)
		}
		return
	}
	if snapshot.state != snapshotStateUnknown || snapshot.effectiveAvailable != 0 || snapshot.codeOwnedReserve != 0 {
		t.Fatalf("uncertain native facts must not supply admission headroom: %+v", snapshot)
	}
}

// Both children have the same uncapped immediate job. The inherited commit
// limit must still govern KDF and ZIP admission. Repeated admission under the
// roomy limit also requires releasing the provisional commit each time.
func TestWindowsNestedJobAdmissionChecksAncestorCommit(t *testing.T) {
	const childFlag = "PICOCRYPT_TEST_NESTED_JOB_CHILD"
	if mode := os.Getenv(childFlag); mode != "" {
		var signal [1]byte
		if _, err := io.ReadFull(os.Stdin, signal[:]); err != nil {
			t.Fatal(err)
		}
		if inJob, ok := windowsProcessInJob(); !ok || !inJob {
			t.Fatal("child is not observed inside its assigned jobs")
		}
		wantKDF := pcv3credential.KDFAdmissionGranted
		wantCause := CauseNone
		var wantWorking error
		if mode == "limited" {
			wantKDF = pcv3credential.KDFAdmissionDeniedInsufficient
			wantCause = CauseInsufficient
			wantWorking = errWorkingMemoryInsufficient
		}
		ctx := context.Background()
		admitter := newAdmitter(windowsSnapshotProvider{})
		decision, cause, err := AdmitKDFWithCause(ctx, admitter, pcv3credential.KDFProfile{MemoryKiB: 1 << 20})
		if err != nil || decision != wantKDF || cause != wantCause {
			t.Errorf("KDF admission = %v, %q, %v; want %v, %q, nil", decision, cause, err, wantKDF, wantCause)
		}
		if err := admitter.admitWorkingMemory(ctx, 1<<30); !errors.Is(err, wantWorking) {
			t.Errorf("working memory admission = %v; want %v", err, wantWorking)
		}
		return
	}
	for _, test := range []struct {
		name  string
		limit uintptr
	}{
		{name: "roomy", limit: 1536 << 20},
		{name: "limited", limit: 512 << 20},
	} {
		t.Run(test.name, func(t *testing.T) {
			runWindowsNestedJobChild(t, childFlag+"="+test.name, test.limit)
		})
	}
}

func runWindowsNestedJobChild(t *testing.T, childEnv string, parentLimit uintptr) {
	t.Helper()

	parentJob, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(parentJob)
	limits := windows.JOBOBJECT_EXTENDED_LIMIT_INFORMATION{}
	limits.BasicLimitInformation.LimitFlags = windows.JOB_OBJECT_LIMIT_JOB_MEMORY
	limits.JobMemoryLimit = parentLimit
	if _, err := windows.SetInformationJobObject(parentJob, windows.JobObjectExtendedLimitInformation,
		uintptr(unsafe.Pointer(&limits)), uint32(unsafe.Sizeof(limits))); err != nil {
		t.Fatalf("set ancestor commit limit: %v", err)
	}
	childJob, err := windows.CreateJobObject(nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(childJob)
	command := exec.Command(os.Args[0], "-test.run=^TestWindowsNestedJobAdmissionChecksAncestorCommit$", "-test.timeout=30s")
	command.Env = append(os.Environ(), childEnv)
	command.Stdout = os.Stdout
	command.Stderr = os.Stderr
	input, err := command.StdinPipe()
	if err != nil {
		t.Fatal(err)
	}
	defer input.Close()
	if err := command.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() {
		_ = command.Process.Kill()
		_ = command.Wait()
	}()
	process, err := windows.OpenProcess(windows.PROCESS_SET_QUOTA|windows.PROCESS_TERMINATE, false, uint32(command.Process.Pid))
	if err != nil {
		t.Fatal(err)
	}
	defer windows.CloseHandle(process)
	if err := windows.AssignProcessToJobObject(parentJob, process); err != nil {
		t.Fatalf("assign ancestor job: %v", err)
	}
	if err := windows.AssignProcessToJobObject(childJob, process); err != nil {
		t.Fatalf("assign immediate nested job: %v", err)
	}
	if _, err := input.Write([]byte{1}); err != nil {
		t.Fatal(err)
	}
	if err := command.Wait(); err != nil {
		t.Fatal(err)
	}
}
