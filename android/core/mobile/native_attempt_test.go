// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import "testing"

func TestNativeAttemptPreTunnelError(t *testing.T) {
 b:=NewBackend(&testHost{}, "{}")
 if _,err:=b.ConnectNative();err==nil{t.Fatal("unsigned-in native connection succeeded")}
 b.mu.Lock();defer b.mu.Unlock()
 if b.connection!="disconnected"||b.lastError==""{t.Fatal("native error not preserved for its generation")}
}

func TestNativeAttemptRejectsStaleCallbacks(t *testing.T) {
 b:=NewBackend(&testHost{}, "{}")
 b.mu.Lock();b.epoch=17;b.connection="connecting";b.mu.Unlock()
 if b.ReadyNative(16)||b.NativeAttemptCurrent(16){t.Fatal("stale generation accepted")}
 b.FailedNative(16,"old failure")
 b.mu.Lock();defer b.mu.Unlock()
 if b.epoch!=17||b.connection!="connecting"||b.lastError=="old failure"{t.Fatal("stale failure altered new attempt")}
}
