package com.waf.zerotrustgateway.core.rules;

/**
 * Guards against ReDoS. {@link java.util.regex.Matcher} reads its input only through
 * {@link #charAt(int)}, so counting those reads bounds the work one match can do. When the budget
 * runs out, an {@link InspectionBudgetExceededException} aborts the match. The engine then treats
 * the value as suspicious (fail closed) rather than letting it through uninspected.
 */
final class BudgetedCharSequence implements CharSequence {

    private final CharSequence delegate;
    private final int offset;
    private final int length;
    private final long[] remaining;

    BudgetedCharSequence(CharSequence delegate, long budget) {
        this(delegate, 0, delegate.length(), new long[] {budget});
    }

    private BudgetedCharSequence(CharSequence delegate, int offset, int length, long[] remaining) {
        this.delegate = delegate;
        this.offset = offset;
        this.length = length;
        this.remaining = remaining;
    }

    @Override
    public char charAt(int index) {
        if (--remaining[0] < 0) {
            throw new InspectionBudgetExceededException();
        }
        return delegate.charAt(offset + index);
    }

    @Override
    public int length() {
        return length;
    }

    @Override
    public CharSequence subSequence(int start, int end) {
        return new BudgetedCharSequence(delegate, offset + start, end - start, remaining);
    }

    @Override
    public String toString() {
        return delegate.subSequence(offset, offset + length).toString();
    }
}
