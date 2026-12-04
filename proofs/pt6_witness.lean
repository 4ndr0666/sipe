import Mathlib.Analysis.Complex.Basic
import Mathlib.LinearAlgebra.Matrix.Defs

namespace OperatorBenchmarkWitness

variable {n : ℕ} [Fact (2 ≤ n)]

theorem oracle_fallacy_unitary_phase_erasure
    (π : Matrix (Fin n) (Fin n) ℂ →ₗ[ℝ] ℝ) :
    ∃ (U1 U2 : Matrix (Fin n) (Fin n) ℂ),
      U1 ≠ U2 ∧
      (U1 * U1.conjTranspose = 1) ∧
      (U2 * U2.conjTranspose = 1) ∧
      π U1 = π U2 := by
  have hn : NeZero n := ⟨by linarith [Fact.out (p := 2 ≤ n)]⟩
  classical
  let a : ℝ := π 1
  let b : ℝ := π (Complex.I • 1)
  by_cases h : a = 0 ∧ b = 0
  · refine ⟨1, -1, ?_, ?_, ?_, ?_⟩
    · intro h_eq
      have h0 : (1 : Matrix (Fin n) (Fin n) ℂ) 0 0 = (-1 : Matrix (Fin n) (Fin n) ℂ) 0 0 :=
        congrFun (congrFun h_eq 0) 0
      simp only [Matrix.one_apply_eq, Matrix.neg_apply] at h0
      have hre : (1 : ℂ).re = (-1 : ℂ).re := congrArg Complex.re h0
      simp only [Complex.one_re, Complex.neg_re] at hre
      linarith
    · simp
    · simp
    · have h_neg : π (-1) = -π 1 := map_neg π 1
      have h1 : π 1 = 0 := h.1
      rw [h_neg, h1, neg_zero]
  · -- Non-degenerate branch
    have h_pos : 0 < a ^ 2 + b ^ 2 := by
      by_contra h'
      have hle : a ^ 2 + b ^ 2 ≤ 0 := by linarith
      have ha : a = 0 := by nlinarith [sq_nonneg a, sq_nonneg b]
      have hb : b = 0 := by nlinarith [sq_nonneg a, sq_nonneg b]
      exact h ⟨ha, hb⟩
    let r : ℝ := Real.sqrt (a ^ 2 + b ^ 2)
    have hr : r ≠ 0 := by
      intro h_zero
      have hx : Real.sqrt (a ^ 2 + b ^ 2) = 0 := h_zero
      rw [Real.sqrt_eq_zero (by positivity)] at hx
      nlinarith [h_pos]
    have hr2 : r ^ 2 = a ^ 2 + b ^ 2 := Real.sq_sqrt (by positivity)
    let c : ℂ := ⟨b / r, -a / r⟩
    let U1 := c • (1 : Matrix (Fin n) (Fin n) ℂ)
    let U2 := -U1
    -- c lies on the unit circle
    have hns : Complex.normSq c = 1 := by
      rw [Complex.normSq_apply]
      have hcre : c.re = b / r := rfl
      have hcim : c.im = -a / r := rfl
      rw [hcre, hcim]
      have key : b / r * (b / r) + -a / r * (-a / r) = (a ^ 2 + b ^ 2) / r ^ 2 := by
        field_simp
        ring
      rw [key, hr2]
      exact div_self (by nlinarith [h_pos])
    have hcstar : c * starRingEnd ℂ c = 1 := by
      rw [Complex.mul_conj, hns]
      norm_num
    have h_u1 : U1 * U1.conjTranspose = 1 := by
      have hstar : star c = starRingEnd ℂ c := rfl
      calc U1 * U1.conjTranspose
          = (star c * c) • (1 : Matrix (Fin n) (Fin n) ℂ) := by
              simp only [U1, Matrix.conjTranspose_smul, Matrix.conjTranspose_one,
                Matrix.mul_smul, smul_smul, Matrix.mul_one]
        _ = 1 := by rw [mul_comm, hstar, hcstar, one_smul]
    refine ⟨U1, U2, ?_, ?_, ?_, ?_⟩
    · -- U1 ≠ U2
      intro h_eq
      have h_entry : c = -c := by
        have h_mat : U1 0 0 = U2 0 0 := by rw [h_eq]
        simp only [U1, U2, Matrix.smul_apply, Matrix.one_apply_eq, smul_eq_mul, mul_one,
          Matrix.neg_apply] at h_mat
        exact h_mat
      have hc0 : c = 0 := by
        apply Complex.ext
        · have h_re : c.re = (-c).re := congrArg Complex.re h_entry
          simp only [Complex.neg_re] at h_re
          simp only [Complex.zero_re]
          linarith
        · have h_im : c.im = (-c).im := congrArg Complex.im h_entry
          simp only [Complex.neg_im] at h_im
          simp only [Complex.zero_im]
          linarith
      have hbre : (b / r : ℝ) = 0 := congrArg Complex.re hc0
      have hare : (-a / r : ℝ) = 0 := congrArg Complex.im hc0
      have hb0 : b = 0 := (div_eq_zero_iff.mp hbre).resolve_right hr
      have ha0 : a = 0 := by
        have hx : -a = 0 := (div_eq_zero_iff.mp hare).resolve_right hr
        linarith
      exact h ⟨ha0, hb0⟩
    · exact h_u1
    · -- U2 unitary
      calc U2 * U2.conjTranspose = -U1 * (-U1).conjTranspose := rfl
        _ = -U1 * -(U1.conjTranspose) := by rw [Matrix.conjTranspose_neg]
        _ = U1 * U1.conjTranspose := by rw [neg_mul, mul_neg, neg_neg]
        _ = 1 := h_u1
    · -- π U1 = π U2
      have hzsplit : ∀ (z : ℂ) (M : Matrix (Fin n) (Fin n) ℂ),
          z • M = z.re • M + z.im • (Complex.I • M) := by
        intro z M
        ext i j
        apply Complex.ext <;>
          simp only [Matrix.smul_apply, Matrix.add_apply, smul_eq_mul,
            Complex.real_smul,
            Complex.add_re, Complex.add_im, Complex.mul_re, Complex.mul_im,
            Complex.I_re, Complex.I_im, Complex.ofReal_re, Complex.ofReal_im,
            add_zero, zero_mul, sub_zero] <;>
          ring
      have hdecomp : U1 = (b / r) • (1 : Matrix (Fin n) (Fin n) ℂ)
          + (-a / r) • (Complex.I • (1 : Matrix (Fin n) (Fin n) ℂ)) := hzsplit c 1
      have hpi1 : π U1 = 0 := by
        rw [hdecomp, map_add, map_smul, map_smul]
        have ha' : π 1 = a := rfl
        have hb' : π (Complex.I • 1) = b := rfl
        rw [ha', hb', smul_eq_mul, smul_eq_mul]
        ring
      have hpi2 : π U2 = 0 := by
        have hx : π (-U1) = -π U1 := map_neg π U1
        have hU2 : U2 = -U1 := rfl
        rw [hU2, hx, hpi1, neg_zero]
      rw [hpi1, hpi2]

end OperatorBenchmarkWitness

-- witness-appended kernel probe (not part of the transmission):
#print axioms OperatorBenchmarkWitness.oracle_fallacy_unitary_phase_erasure
