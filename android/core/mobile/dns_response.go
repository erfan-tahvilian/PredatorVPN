// SPDX-License-Identifier: GPL-3.0-or-later
package mobile

import (
	"errors"
	"golang.org/x/net/dns/dnsmessage"
	"strings"
)

func validateDNSResponse(query, answer []byte) error {
	if len(query) < 17 || len(query) > 4096 || len(answer) < 17 || len(answer) > 4096 {
		return errors.New("Invalid DNS message size")
	}
	var q, a dnsmessage.Parser
	qh, err := q.Start(query)
	if err != nil {
		return err
	}
	ah, err := a.Start(answer)
	if err != nil {
		return err
	}
	if qh.Response || !ah.Response || qh.ID != ah.ID || qh.OpCode != ah.OpCode || ah.Truncated {
		return errors.New("DNS response did not match request")
	}
	qs, err := q.AllQuestions()
	if err != nil {
		return err
	}
	as, err := a.AllQuestions()
	if err != nil {
		return err
	}
	if len(qs) != 1 || len(as) != 1 || !strings.EqualFold(qs[0].Name.String(), as[0].Name.String()) || qs[0].Type != as[0].Type || qs[0].Class != as[0].Class {
		return errors.New("DNS response question mismatch")
	}
	if ah.RCode != dnsmessage.RCodeSuccess && ah.RCode != dnsmessage.RCodeNameError {
		return errors.New("DNS resolver returned an error")
	}
	return nil
}

func validDNSQuery(data []byte) bool {
	if len(data) < 17 || len(data) > 4096 {
		return false
	}
	var p dnsmessage.Parser
	h, err := p.Start(data)
	if err != nil || h.Response || h.OpCode != 0 {
		return false
	}
	q, err := p.AllQuestions()
	return err == nil && len(q) == 1
}
