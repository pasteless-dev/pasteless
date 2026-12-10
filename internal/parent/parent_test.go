package parent

import (
	"os"
	"os/exec"
	"testing"
	"time"
)

// TestMain makes the test program act as the child when the variable
// PARENT_TEST_CHILD is set.
func TestMain(m *testing.M) {
	if os.Getenv("PARENT_TEST_CHILD") != "" {
		if err := Watch(func() { os.Exit(0) }); err != nil {
			println(err.Error())
			os.Exit(3)
		}
		time.Sleep(30 * time.Second)
		os.Exit(4) // the starter did not stop us
	}
	os.Exit(m.Run())
}

func child(t *testing.T) *exec.Cmd {
	t.Helper()
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), "PARENT_TEST_CHILD=1")
	return cmd
}

func exited(cmd *exec.Cmd) chan error {
	done := make(chan error, 1)
	go func() { done <- cmd.Wait() }()
	return done
}

func TestChildStopsWhenTheStarterClosesThePipe(t *testing.T) {
	cmd := child(t)
	w, err := Start(cmd)
	if err != nil {
		t.Fatal(err)
	}
	done := exited(cmd)
	select {
	case err := <-done:
		t.Fatalf("the child stopped too early: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	w.Close() // the starter stops
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("the child stopped with %v", err)
		}
	case <-time.After(5 * time.Second):
		cmd.Process.Kill()
		t.Fatal("the child did not stop")
	}
}

// The starter can start two children. Each has its own pipe.
func TestTwoChildrenHaveTheirOwnPipe(t *testing.T) {
	a, b := child(t), child(t)
	wa, err := Start(a)
	if err != nil {
		t.Fatal(err)
	}
	wb, err := Start(b)
	if err != nil {
		t.Fatal(err)
	}
	defer wb.Close()
	da := exited(a)
	db := exited(b)
	wa.Close()
	select {
	case err := <-da:
		if err != nil {
			t.Fatal(err)
		}
	case <-time.After(5 * time.Second):
		a.Process.Kill()
		t.Fatal("the first child did not stop")
	}
	select {
	case err := <-db:
		t.Fatalf("the second child stopped with the first: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	wb.Close()
	<-db
}

func TestNoVariableMeansNoWatch(t *testing.T) {
	os.Unsetenv(Env)
	if err := Watch(func() { t.Error("stop called") }); err != nil {
		t.Fatal(err)
	}
	time.Sleep(50 * time.Millisecond)
}

func TestWrongValueIsAnError(t *testing.T) {
	for _, v := range []string{"x", "", "1", "-3"} {
		t.Setenv(Env, v)
		if err := Watch(func() {}); err == nil {
			t.Errorf("%q: no error", v)
		}
	}
}

func TestStartKeepsTheOtherVariables(t *testing.T) {
	cmd := exec.Command("true")
	cmd.Env = []string{"A=1", Env + "=9"}
	w, err := Start(cmd)
	if err != nil {
		t.Fatal(err)
	}
	defer w.Close()
	cmd.Wait()
	want := []string{"A=1", Env + "=3"}
	if len(cmd.Env) != 2 || cmd.Env[0] != want[0] || cmd.Env[1] != want[1] {
		t.Fatalf("%v", cmd.Env)
	}
}
